package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type allowAllCSRF struct{}

func (allowAllCSRF) Validate(context.Context, *http.Request, httpx.Principal) bool { return true }

func apiTestUUID(n int) string {
	return fmt.Sprintf("019bf3d0-7c8a-7b2e-9a41-%012x", n)
}

func apiSeedDo(t *testing.T, st *store.Store, query string, args ...any) {
	t.Helper()
	if _, err := st.Exec(context.Background(), query, args...); err != nil {
		t.Fatalf("seed exec %q: %v", query, err)
	}
}

func seedUserAPI(t *testing.T, st *store.Store, n int) string {
	t.Helper()
	id := apiTestUUID(3000 + n)
	now, err := st.CurrentMillis(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	apiSeedDo(t, st, `INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, created_at, updated_at)
		VALUES (?, ?, ?, '', 1, 1, ?, ?)`, id, fmt.Sprintf("api-user-%d-%d@example.com", n, now), fmt.Sprintf("API User %d", n), now, now)
	return id
}

func seedEnvAPI(t *testing.T, st *store.Store, n int) string {
	t.Helper()
	id := apiTestUUID(4000 + n)
	now, err := st.CurrentMillis(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	apiSeedDo(t, st, `INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, ?, 'agent', ?, ?)`,
		id, fmt.Sprintf("api-env-%d", n), now, now)
	return id
}

func seedPlatformTemplateAPI(t *testing.T, st *store.Store, userID string, key authz.TemplateKey) {
	t.Helper()
	var roleID string
	if err := st.QueryRow(context.Background(),
		"SELECT id FROM roles WHERE team_id IS NULL AND template_key = ?", string(key)).Scan(&roleID); err != nil {
		t.Fatalf("lookup role %s: %v", key, err)
	}
	now, _ := st.CurrentMillis(context.Background())
	apiSeedDo(t, st, "INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)", userID, roleID, now)
}

func authzAPIDo(t *testing.T, h http.Handler, method, target, userID, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "https://app.example.com"+target, reader)
	if userID != "" {
		req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "sess:" + userID})
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeAuthzAPI(t *testing.T, rec *httptest.ResponseRecorder) core.Envelope {
	t.Helper()
	env := decodeAPIEnvelope(t, rec)
	return env
}

func TestAuthzAdminAPITeamRoleGrantsExceptionsObjectsAndAuditDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		engine, err := authzengine.NewEngine(st)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "api-authz-flow"})
		if err != nil {
			t.Fatal(err)
		}
		suite, err := crypto.NewDefaultSuite("")
		if err != nil {
			t.Fatal(err)
		}
		apiKeys, err := identity.New(st, suite,
			identity.WithAuditWriter(writer),
			identity.WithAPIKeyTeamAuthorizer(engine),
		)
		if err != nil {
			t.Fatal(err)
		}
		svc, err := authzadmin.New(st, engine,
			authzadmin.WithAuditWriter(writer),
			authzadmin.WithTeamAPIKeyRevoker(apiKeys),
		)
		if err != nil {
			t.Fatal(err)
		}
		auth := authFunc(func(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
			switch mode {
			case httpx.AuthMethodSession:
				cookie, err := r.Cookie("__Host-containix_session")
				if err != nil || !strings.HasPrefix(cookie.Value, "sess:") {
					return httpx.Principal{}, httpx.ErrUnauthenticated
				}
				userID := strings.TrimPrefix(cookie.Value, "sess:")
				if userID == "" {
					return httpx.Principal{}, httpx.ErrUnauthenticated
				}
				return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: userID, PrincipalID: "sess-" + userID}, nil
			case httpx.AuthMethodAPIKey:
				token, ok := httpx.ParseBearerToken(r)
				if !ok || !strings.HasPrefix(token, "key:") {
					return httpx.Principal{}, httpx.ErrUnauthenticated
				}
				keyID := strings.TrimPrefix(token, "key:")
				return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: keyID, PrincipalID: keyID}, nil
			default:
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}
		})
		sinkWriter, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "api-authz-sink"})
		if err != nil {
			t.Fatal(err)
		}
		reg := httpx.NewRegistry(httpx.RegistryOptions{
			Services: httpx.GateServices{
				Authenticator: auth,
				Authorizer:    engine,
				AuditSink:     &audit.Sink{Writer: sinkWriter},
				CSRFValidator: allowAllCSRF{},
			},
		})
		if err := api.RegisterWithServices(reg, nil, nil, api.WithAuthzAdminService(svc)); err != nil {
			t.Fatal(err)
		}
		h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
		doc, err := contract.DocumentOf(reg.Snapshot())
		if err != nil {
			t.Fatal(err)
		}
		validateResponse := func(method, path string, rec *httptest.ResponseRecorder) {
			t.Helper()
			pathOnly, _, _ := strings.Cut(path, "?")
			if err := doc.ValidateResponse(contract.ResponseInput{
				Method: method, Path: pathOnly, Status: rec.Code,
				ContentType: rec.Header().Get("Content-Type"),
				Body:        rec.Body.Bytes(), Headers: rec.Header(),
			}); err != nil {
				t.Fatalf("%s %s -> %d violates contract: %v body=%s", method, path, rec.Code, err, rec.Body.String())
			}
		}

		admin := seedUserAPI(t, st, 1)
		owner := seedUserAPI(t, st, 2)
		member := seedUserAPI(t, st, 3)
		outsider := seedUserAPI(t, st, 4)
		seedPlatformTemplateAPI(t, st, admin, authz.TemplatePlatformAdmin)
		env1, env2 := seedEnvAPI(t, st, 1), seedEnvAPI(t, st, 2)

		// 未认证 401。
		rec := authzAPIDo(t, h, http.MethodGet, "/api/v1/teams", "", "", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated teams = %d %s", rec.Code, rec.Body.String())
		}

		// 创建团队：201 + Location + ETag；严格 JSON 校验；重复 409；跨权限 403。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams", admin, `{"name":"Platform Team","description":"desc"}`, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create team = %d %s", rec.Code, rec.Body.String())
		}
		if !strings.HasPrefix(rec.Header().Get("Location"), "/api/v1/teams/") || rec.Header().Get("ETag") == "" {
			t.Fatalf("create team headers = %v", rec.Header())
		}
		validateResponse(http.MethodPost, "/api/v1/teams", rec)
		var team struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(decodeAuthzAPI(t, rec).Data, &team); err != nil || team.Name != "Platform Team" {
			t.Fatalf("team response = %+v err=%v", team, err)
		}
		teamID := team.ID
		teamETag := rec.Header().Get("ETag")

		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams", admin, `{"name":"Platform Team"}`, nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("duplicate team = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams", admin, `{"name":"X","bogus":true}`, nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unknown field team = %d %s", rec.Code, rec.Body.String())
		}
		if env := decodeAuthzAPI(t, rec); len(envelopeFields(t, env)) != 1 || envelopeFields(t, env)[0].Code != core.FieldUnknownField {
			t.Fatalf("unknown field fields = %+v", envelopeFields(t, env))
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams", outsider, `{"name":"No"}`, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("outsider create team = %d %s", rec.Code, rec.Body.String())
		}

		// 列表偏移分页/未知参数 422；GET 详情 ETag；PATCH If-Match 412 边界。
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/teams?limit=1&offset=0", admin, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list teams = %d %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(string(decodeAuthzAPI(t, rec).Data), `"pagination"`) {
			t.Fatalf("list teams missing pagination: %s", rec.Body.String())
		}
		validateResponse(http.MethodGet, "/api/v1/teams", rec)
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/teams?limit=1&bogus=2", admin, "", nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unknown query = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/teams/"+teamID, admin, "", nil)
		if rec.Code != http.StatusOK || rec.Header().Get("ETag") == "" {
			t.Fatalf("get team = %d hdr=%v %s", rec.Code, rec.Header(), rec.Body.String())
		}
		validateResponse(http.MethodGet, "/api/v1/teams/"+teamID, rec)
		rec = authzAPIDo(t, h, http.MethodPatch, "/api/v1/teams/"+teamID, admin, `{"description":"updated"}`, map[string]string{"If-Match": `"wrong"`})
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("stale team patch = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPatch, "/api/v1/teams/"+teamID, admin, `{"description":"updated"}`, map[string]string{"If-Match": teamETag})
		if rec.Code != http.StatusOK {
			t.Fatalf("team patch = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPatch, "/api/v1/teams/"+teamID, rec)
		updatedTeamETag := rec.Header().Get("ETag")
		if updatedTeamETag == "" || updatedTeamETag == teamETag {
			t.Fatalf("team patch ETag = %q (prev %q)", updatedTeamETag, teamETag)
		}

		// 成员治理：admin 添加 owner，owner 以团队通道管理成员与自定义角色。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams/"+teamID+"/members", admin, fmt.Sprintf(`{"user_id":%q,"role":"owner"}`, owner), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("add owner = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPost, "/api/v1/teams/"+teamID+"/members", rec)
		// 详情 ETag 覆盖成员：添加成员后 ETag 必变，旧 ETag If-Match 412。
		getRec := authzAPIDo(t, h, http.MethodGet, "/api/v1/teams/"+teamID, admin, "", nil)
		if getRec.Code != http.StatusOK {
			t.Fatalf("get team after add member = %d %s", getRec.Code, getRec.Body.String())
		}
		memberETag := getRec.Header().Get("ETag")
		if memberETag == "" || memberETag == updatedTeamETag {
			t.Fatalf("team detail ETag after add member = %q (prev %q)", memberETag, updatedTeamETag)
		}
		validateResponse(http.MethodGet, "/api/v1/teams/"+teamID, getRec)
		staleRec := authzAPIDo(t, h, http.MethodPatch, "/api/v1/teams/"+teamID, admin, `{"description":"stale"}`, map[string]string{"If-Match": updatedTeamETag})
		if staleRec.Code != http.StatusPreconditionFailed {
			t.Fatalf("stale team patch after add member = %d %s, want 412", staleRec.Code, staleRec.Body.String())
		}
		var ownerMember struct {
			UserID string `json:"user_id"`
			Role   string `json:"role"`
			Roles  []struct {
				TemplateKey string `json:"template_key"`
			} `json:"roles"`
		}
		if err := json.Unmarshal(decodeAuthzAPI(t, rec).Data, &ownerMember); err != nil || ownerMember.Role != "owner" ||
			len(ownerMember.Roles) != 1 || ownerMember.Roles[0].TemplateKey != "team_owner" {
			t.Fatalf("owner member = %+v err=%v", ownerMember, err)
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams/"+teamID+"/members", owner, fmt.Sprintf(`{"user_id":%q}`, member), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("owner add member = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams/"+teamID+"/members", admin, fmt.Sprintf(`{"user_id":%q}`, member), nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("duplicate member = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/teams/"+teamID+"/members/"+owner, admin, "", nil)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "last_team_owner") {
			t.Fatalf("remove last owner = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/teams/"+teamID, owner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner get team = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/teams", owner, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("owner list teams = %d %s", rec.Code, rec.Body.String())
		}

		// 角色：owner 创建团队自定义角色、拒绝平台专属/危险动作；内置模板只读；管理员创建平台自定义角色。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/roles", owner,
			fmt.Sprintf(`{"team_id":%q,"name":"Custom","permissions":["container:read","container:use"]}`, teamID), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("owner create role = %d %s", rec.Code, rec.Body.String())
		}
		var customRole struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(decodeAuthzAPI(t, rec).Data, &customRole); err != nil || customRole.ID == "" {
			t.Fatalf("custom role = %+v err=%v", customRole, err)
		}
		roleETag := rec.Header().Get("ETag")
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/roles", owner,
			fmt.Sprintf(`{"team_id":%q,"name":"Bad","permissions":["config:share"]}`, teamID), nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("forbidden team permission = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/roles?team_id="+teamID, owner, "", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"template_key":"team_owner"`) {
			t.Fatalf("owner list team roles = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodGet, "/api/v1/roles?team_id="+teamID, rec)
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/roles", owner, "", nil)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"platform_admin"`) ||
			!strings.Contains(rec.Body.String(), `"team_owner"`) {
			t.Fatalf("owner list own team roles = %d %s", rec.Code, rec.Body.String())
		}
		// 找到内置 team_owner id 并尝试修改/删除 403。
		var ownerRoleID string
		if err := st.QueryRow(context.Background(),
			"SELECT id FROM roles WHERE team_id = ? AND template_key = 'team_owner'", teamID).Scan(&ownerRoleID); err != nil {
			t.Fatal(err)
		}
		rec = authzAPIDo(t, h, http.MethodPatch, "/api/v1/roles/"+ownerRoleID, owner, `{"description":"nope"}`, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("patch builtin role = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/roles/"+ownerRoleID, owner, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("delete builtin role = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPatch, "/api/v1/roles/"+customRole.ID, owner,
			`{"description":"changed"}`, map[string]string{"If-Match": roleETag})
		if rec.Code != http.StatusOK {
			t.Fatalf("patch custom role = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/roles/"+customRole.ID, owner, "",
			map[string]string{"If-Match": `"bad"`})
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("delete role bad etag = %d %s", rec.Code, rec.Body.String())
		}
		// 412 响应无 ETag；用最新 GET 获取 ETag 后删除。
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/roles/"+customRole.ID, owner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("get custom role = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/roles/"+customRole.ID, owner, "",
			map[string]string{"If-Match": rec.Header().Get("ETag")})
		if rec.Code != http.StatusNoContent {
			t.Fatalf("delete custom role = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/roles", admin, `{"name":"Platform Custom","permissions":["settings:read"]}`, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("admin create platform role = %d %s", rec.Code, rec.Body.String())
		}
		var platformRole struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(decodeAuthzAPI(t, rec).Data, &platformRole); err != nil {
			t.Fatal(err)
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/roles/"+platformRole.ID, admin, "", nil)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("admin delete platform role = %d %s", rec.Code, rec.Body.String())
		}

		// 标签：etag_required（缺失 428、错 ETag 412、正确 200），归一化小写；写需 environment:update + manage 范围。
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/environments/"+env1+"/tags", admin, "", nil)
		if rec.Code != http.StatusOK || rec.Header().Get("ETag") == "" {
			t.Fatalf("get env tags = %d %s", rec.Code, rec.Body.String())
		}
		tagsETag := rec.Header().Get("ETag")
		rec = authzAPIDo(t, h, http.MethodPut, "/api/v1/environments/"+env1+"/tags", admin, `{"tags":["Prod","EU"]}`, nil)
		if rec.Code != http.StatusPreconditionRequired {
			t.Fatalf("put tags missing if-match = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPut, "/api/v1/environments/"+env1+"/tags", admin, `{"tags":["Prod","EU"]}`, map[string]string{"If-Match": `"bad"`})
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("put tags bad if-match = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPut, "/api/v1/environments/"+env1+"/tags", admin, `{"tags":["Prod","EU"]}`, map[string]string{"If-Match": tagsETag})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tags":["eu","prod"]`) {
			t.Fatalf("put tags = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPut, "/api/v1/environments/"+env1+"/tags", rec)
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/environments/"+env2+"/tags", admin, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("get env2 tags = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPut, "/api/v1/environments/"+env2+"/tags", admin, `{"tags":["prod"]}`,
			map[string]string{"If-Match": rec.Header().Get("ETag")})
		if rec.Code != http.StatusOK {
			t.Fatalf("put env2 tags = %d %s", rec.Code, rec.Body.String())
		}

		// 授权边：创建/列表/批量/删除；读取敏感页团队 read 级别 403，写团队 403。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/environments/"+env1+"/grants", admin,
			fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:read"}`, teamID), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create grant = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPost, "/api/v1/environments/"+env1+"/grants", rec)
		var grant struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(decodeAuthzAPI(t, rec).Data, &grant); err != nil || grant.ID == "" {
			t.Fatalf("grant = %+v err=%v", grant, err)
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/environments/"+env1+"/grants", owner,
			fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:use"}`, teamID), nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("owner create grant = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/environments/"+env1+"/grants", owner, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("owner list grants at read scope = %d %s", rec.Code, rec.Body.String())
		}
		// 创建 manage 例外后，团队 owner 可读取敏感授权页（environment:read 动作 + manage 级别）。
		expires := core.Millis(core.NowMillis()).Add(3600_000_000_000)
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/environments/"+env1+"/exceptions", admin,
			fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:manage","reason":"audit","expires_at":%q}`,
				teamID, expires.Format()), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create exception = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPost, "/api/v1/environments/"+env1+"/exceptions", rec)
		var exc struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(decodeAuthzAPI(t, rec).Data, &exc); err != nil || exc.ID == "" {
			t.Fatalf("exception = %+v err=%v", exc, err)
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/environments/"+env1+"/grants", owner, "", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), grant.ID) {
			t.Fatalf("owner list grants at manage level = %d %s", rec.Code, rec.Body.String())
		}
		// 过期时间过去 -> 422。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/environments/"+env1+"/exceptions", admin,
			fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:read","reason":"past","expires_at":"2020-01-01T00:00:00.000Z"}`, teamID), nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("past exception = %d %s", rec.Code, rec.Body.String())
		}
		// 标签批量授权（prod 匹配 env1/env2）。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/environments/"+env1+"/grants/batch", admin,
			fmt.Sprintf(`{"tags":["prod"],"subject_type":"team","subject_id":%q,"permission":"environment:use","action":"grant"}`, teamID), nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"succeeded":2`) {
			t.Fatalf("batch grant = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPost, "/api/v1/environments/"+env1+"/grants/batch", rec)
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/environments/"+env1+"/grants/batch", admin,
			fmt.Sprintf(`{"tag":"prod","subject_type":"team","subject_id":%q,"permission":"environment:use","action":"revoke"}`, teamID), nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"succeeded":2`) {
			t.Fatalf("batch revoke = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/environments/"+env1+"/grants/"+grant.ID, admin, "", nil)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("delete grant = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/environments/"+env1+"/grants/"+grant.ID, admin, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("repeat delete grant = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/environments/"+env1+"/exceptions", admin, "", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), exc.ID) {
			t.Fatalf("list exceptions = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/environments/"+env1+"/exceptions/"+exc.ID, admin, "", nil)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("revoke exception = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/environments/"+env1+"/exceptions/"+exc.ID, admin, "", nil)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("repeat revoke exception = %d %s", rec.Code, rec.Body.String())
		}

		// 对象认领/共享：claim 平台专属；对象层 404 防枚举；共享 CRUD；仅六类规范字面量路径可用。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/obj-1/claim", owner, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("owner claim = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/obj-1/claim", admin, "", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"owner_id":"`+admin+`"`) {
			t.Fatalf("admin claim = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/obj-1/claim", rec)
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/obj-1/claim", admin,
			fmt.Sprintf(`{"owner_type":"team","owner_id":%q}`, teamID), nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"owner_type":"team"`) {
			t.Fatalf("admin transfer = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/docker/"+env1+"/objects/container/obj-1/shares", admin, "", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items":[]`) {
			t.Fatalf("list shares = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodGet, "/api/v1/docker/"+env1+"/objects/container/obj-1/shares", rec)
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/obj-1/shares", admin,
			fmt.Sprintf(`{"grantee_type":"user","grantee_id":%q,"permission":"reference"}`, member), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create share = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/obj-1/shares", rec)
		var share struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(decodeAuthzAPI(t, rec).Data, &share); err != nil || share.ID == "" {
			t.Fatalf("share = %+v err=%v", share, err)
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/obj-1/shares", admin,
			fmt.Sprintf(`{"grantee_type":"user","grantee_id":%q}`, member), nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("duplicate share = %d %s", rec.Code, rec.Body.String())
		}
		// 通用 {kind} 对象共享路由已移除：非规范/复数路径不匹配任何已注册路由，返回统一 404。
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/docker/"+env1+"/objects/containers/obj-1/shares", admin, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("generic kind plural list shares = %d %s, want 404", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/docker/"+env1+"/objects/Image/img-1/shares", owner, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-canonical uppercase kind list shares = %d %s, want 404", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/docker/"+env1+"/objects/container/missing/shares", admin, "", nil)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"message":"Not found."`) {
			t.Fatalf("missing object shares = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/docker/"+env1+"/objects/container/obj-1/shares/"+share.ID, admin, "", nil)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("delete share = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/docker/"+env1+"/objects/container/obj-1/shares/"+share.ID, admin, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("repeat delete share = %d %s", rec.Code, rec.Body.String())
		}

		// 团队删除（软删除、清理与审计）后 GET 404。
		rec = authzAPIDo(t, h, http.MethodDelete, "/api/v1/teams/"+teamID, admin, "", nil)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("delete team = %d %s", rec.Code, rec.Body.String())
		}
		validateResponse(http.MethodDelete, "/api/v1/teams/"+teamID, rec)
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/teams/"+teamID, admin, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("get deleted team = %d %s", rec.Code, rec.Body.String())
		}

		// 审计落库：业务事件 + 网关/服务拒绝事件；响应不泄露内部错误。
		rows, err := st.Query(context.Background(), "SELECT DISTINCT action FROM audit_logs ORDER BY action")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		actions := map[string]bool{}
		for rows.Next() {
			var action string
			if err := rows.Scan(&action); err != nil {
				t.Fatal(err)
			}
			actions[action] = true
		}
		for _, want := range []string{
			"team.created", "team.updated", "team.membership.added", "role.created", "role.deleted",
			"environment.tags.updated", "environment.grant.created", "environment.grant.deleted",
			"environment.grant.batch_applied", "environment.grant_exception.created",
			"environment.grant_exception.revoked", "object.claimed", "object.ownership.transferred",
			"object.share.created", "object.share.revoked", "team.deleted", "authorization.denied",
		} {
			if !actions[want] {
				t.Errorf("audit action %q missing; have %v", want, actions)
			}
		}
	})
}

func TestAuthzAdminAPIObjectPermissionEdgesAndLiteralRoutes(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		engine, err := authzengine.NewEngine(st)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "api-authz-edges"})
		if err != nil {
			t.Fatal(err)
		}
		suite, err := crypto.NewDefaultSuite("")
		if err != nil {
			t.Fatal(err)
		}
		apiKeys, err := identity.New(st, suite,
			identity.WithAuditWriter(writer),
			identity.WithAPIKeyTeamAuthorizer(engine),
		)
		if err != nil {
			t.Fatal(err)
		}
		svc, err := authzadmin.New(st, engine,
			authzadmin.WithAuditWriter(writer),
			authzadmin.WithTeamAPIKeyRevoker(apiKeys),
		)
		if err != nil {
			t.Fatal(err)
		}
		auth := authFunc(func(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
			switch mode {
			case httpx.AuthMethodSession:
				cookie, err := r.Cookie("__Host-containix_session")
				if err != nil || !strings.HasPrefix(cookie.Value, "sess:") {
					return httpx.Principal{}, httpx.ErrUnauthenticated
				}
				userID := strings.TrimPrefix(cookie.Value, "sess:")
				return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: userID, PrincipalID: "sess-" + userID}, nil
			case httpx.AuthMethodAPIKey:
				token, ok := httpx.ParseBearerToken(r)
				if !ok || !strings.HasPrefix(token, "key:") {
					return httpx.Principal{}, httpx.ErrUnauthenticated
				}
				keyID := strings.TrimPrefix(token, "key:")
				return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: keyID, PrincipalID: keyID}, nil
			default:
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}
		})
		reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
			Authenticator: auth, Authorizer: engine, AuditSink: &audit.Sink{Writer: writer}, CSRFValidator: allowAllCSRF{},
		}})
		if err := api.RegisterWithServices(reg, nil, nil, api.WithAuthzAdminService(svc)); err != nil {
			t.Fatal(err)
		}
		h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
		// 仅保留六类规范字面量对象共享路由，且每类 RouteMeta.Permission 与路径/动作完全一致；
		// 通用 {kind} 对象共享路由不得注册（避免固定 container:share 元数据 oracle）。
		metaByMethodPath := map[string]httpx.RouteMeta{}
		for _, meta := range reg.Snapshot() {
			metaByMethodPath[meta.Method+" "+meta.Path] = meta
		}
		for _, kind := range []string{"container", "image", "volume", "network", "config", "secret"} {
			cases := []struct {
				method, path, csrf string
			}{
				{http.MethodGet, "/api/v1/docker/{envId}/objects/" + kind + "/{objectId}/shares", string(httpx.MetaCSRFNone)},
				{http.MethodPost, "/api/v1/docker/{envId}/objects/" + kind + "/{objectId}/shares", string(httpx.MetaCSRFRequired)},
				{http.MethodDelete, "/api/v1/docker/{envId}/objects/" + kind + "/{objectId}/shares/{shareId}", string(httpx.MetaCSRFRequired)},
			}
			for _, tc := range cases {
				meta, ok := metaByMethodPath[tc.method+" "+tc.path]
				if !ok {
					t.Fatalf("missing literal %s route %s %s", kind, tc.method, tc.path)
				}
				if meta.Permission != kind+":share" || meta.Scope != httpx.MetaScopeObject ||
					meta.Auth != httpx.MetaAuthSessionOrAPIKey || string(meta.CSRF) != tc.csrf ||
					!strings.Contains(meta.ID, "."+kind) {
					t.Fatalf("literal %s route meta = %+v", kind, meta)
				}
			}
		}
		for _, path := range []string{
			"GET /api/v1/docker/{envId}/objects/{kind}/{objectId}/shares",
			"POST /api/v1/docker/{envId}/objects/{kind}/{objectId}/shares",
			"DELETE /api/v1/docker/{envId}/objects/{kind}/{objectId}/shares/{shareId}",
		} {
			if _, exists := metaByMethodPath[path]; exists {
				t.Fatalf("generic object share route still registered: %s", path)
			}
		}
		admin := seedUserAPI(t, st, 10)
		owner := seedUserAPI(t, st, 11)
		member := seedUserAPI(t, st, 12)
		seedPlatformTemplateAPI(t, st, admin, authz.TemplatePlatformAdmin)
		envID := seedEnvAPI(t, st, 10)
		now, _ := st.CurrentMillis(context.Background())
		teamID := apiTestUUID(5000)
		apiSeedDo(t, st, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, 'edge-team', ?, ?)", teamID, now, now)
		apiSeedDo(t, st, `INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
			VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, teamID, owner, now, now)
		apiSeedDo(t, st, `INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
			VALUES (?, ?, 'member', 'manual', NULL, ?, ?)`, teamID, member, now, now)
		roleOwner := apiTestUUID(5100)
		apiSeedDo(t, st, `INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
			VALUES (?, ?, 'custom_edge_owner', 'Edge Owner', '', 0, ?, ?)`, roleOwner, teamID, now, now)
		for _, perm := range []string{"environment:read", "container:read", "container:share", "image:share"} {
			apiSeedDo(t, st, "INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", roleOwner, perm)
		}
		apiSeedDo(t, st, "INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)", owner, roleOwner, now)
		roleMember := apiTestUUID(5101)
		apiSeedDo(t, st, `INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
			VALUES (?, ?, 'custom_edge_member', 'Edge Member', '', 0, ?, ?)`, roleMember, teamID, now, now)
		apiSeedDo(t, st, "INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", roleMember, "environment:read")
		apiSeedDo(t, st, "INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)", member, roleMember, now)
		apiSeedDo(t, st, `INSERT INTO environment_grants (id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at)
			VALUES (?, ?, 'team', ?, 'environment:use', NULL, ?, ?)`, apiTestUUID(5200), envID, teamID, now, now)

		// 六类规范字面量共享路径均可用：平台管理员认领后按各自路径查询共享列表 200。
		for _, kind := range []string{"container", "image", "volume", "network", "config", "secret"} {
			obj := "literal-" + kind
			rec := authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+envID+"/objects/"+kind+"/"+obj+"/claim", admin, "", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("claim %s literal object = %d %s", kind, rec.Code, rec.Body.String())
			}
			rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/docker/"+envID+"/objects/"+kind+"/"+obj+"/shares", admin, "", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("list %s literal shares = %d %s", kind, rec.Code, rec.Body.String())
			}
		}

		// 字面量路径精确声明权限：owner 有 image:share 但无 container:read 等；image share 允许，
		// member 无 :share 动作 403；对象不存在/不归属 404 不泄露存在性。
		rec := authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+envID+"/objects/image/img-1/claim", admin,
			fmt.Sprintf(`{"owner_type":"team","owner_id":%q}`, teamID), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("claim image = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+envID+"/objects/image/img-1/shares", owner,
			fmt.Sprintf(`{"grantee_type":"user","grantee_id":%q}`, member), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("owner image share = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/docker/"+envID+"/objects/image/img-1/shares", member, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("member list shares = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/docker/"+envID+"/objects/image/no-such/shares", owner, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("missing image shares = %d %s", rec.Code, rec.Body.String())
		}
		// owner 无 config:share 动作（平台专属），config 对象 claim 后也无法共享 403。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+envID+"/objects/config/cfg-1/claim", admin, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("claim config = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+envID+"/objects/config/cfg-1/shares", owner,
			fmt.Sprintf(`{"grantee_type":"user","grantee_id":%q}`, member), nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("team owner config share = %d %s", rec.Code, rec.Body.String())
		}
		// 平台 admin 可 config 共享；错误 permission 422。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+envID+"/objects/config/cfg-1/shares", admin,
			fmt.Sprintf(`{"grantee_type":"user","grantee_id":%q,"permission":"write"}`, member), nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("bad share permission = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+envID+"/objects/config/cfg-1/shares", admin,
			fmt.Sprintf(`{"grantee_type":"user","grantee_id":%q}`, member), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("admin config share = %d %s", rec.Code, rec.Body.String())
		}
		// 环境不存在 -> 404；未知参数 -> 422；严格 JSON 未知字段 -> 422。
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/docker/"+apiTestUUID(9999)+"/objects/config/cfg-1/claim", admin, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("claim missing env = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/roles/"+apiTestUUID(9999), admin, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("get missing role = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodGet, "/api/v1/environments/"+envID+"/grants?bogus=1", admin, "", nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unknown query grants = %d %s", rec.Code, rec.Body.String())
		}
		rec = authzAPIDo(t, h, http.MethodPost, "/api/v1/teams/"+teamID+"/members", admin,
			fmt.Sprintf(`{"user_id":%q,"unknown":1}`, member), nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unknown field member = %d %s", rec.Code, rec.Body.String())
		}
		// API Key 主体：个人密钥按 owner 权限与密钥 permissions 交集；缺权限 403。
		keyID := apiTestUUID(6000)
		apiSeedDo(t, st, `INSERT INTO api_keys
			(id, scope, owner_user_id, team_id, name, token_prefix, token_hash, permissions, expires_at, last_used_at, revoked_at, revoked_reason, created_at, updated_at)
			VALUES (?, 'personal', ?, NULL, 'read key', 'cnx_12345678', 'hash-read-key', '["team:list"]', NULL, NULL, NULL, NULL, ?, ?)`,
			keyID, admin, now, now)
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/teams", nil)
		req.Header.Set("Authorization", "Bearer key:"+keyID)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("api key team list = %d %s", rec.Code, rec.Body.String())
		}
		req = httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/teams", strings.NewReader(`{"name":"KeyTeam"}`))
		req.Header.Set("Authorization", "Bearer key:"+keyID)
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("api key without team:create = %d %s", rec.Code, rec.Body.String())
		}
	})
}
