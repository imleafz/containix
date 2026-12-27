package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type csrfValidatorFunc func(ctx context.Context, r *http.Request, principal httpx.Principal) bool

func (f csrfValidatorFunc) Validate(ctx context.Context, r *http.Request, principal httpx.Principal) bool {
	if f == nil {
		return false
	}
	return f(ctx, r, principal)
}

type countingRateLimiter struct {
	mu           sync.Mutex
	preAuthCalls int
	principal    int
}

func (l *countingRateLimiter) AllowPreAuth(context.Context, *http.Request, httpx.RouteMeta, httpx.ClientInfo) httpx.RateLimitResult {
	l.mu.Lock()
	l.preAuthCalls++
	l.mu.Unlock()
	return httpx.RateLimitResult{Allowed: true}
}

func (l *countingRateLimiter) AllowPrincipal(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) httpx.RateLimitResult {
	l.mu.Lock()
	l.principal++
	l.mu.Unlock()
	return httpx.RateLimitResult{Allowed: true}
}

func (l *countingRateLimiter) counts() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.preAuthCalls, l.principal
}

func allowAuthorizer() authorizerFunc {
	return authorizerFunc{authorize: func(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) error {
		return nil
	}}
}

func newSettingsTestRegistry(t *testing.T, gates httpx.GateServices) (http.Handler, *httpx.Registry, *settings.Service) {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	svc, err := settings.NewService(st)
	if err != nil {
		t.Fatalf("settings.NewService: %v", err)
	}
	if gates.Authenticator == nil {
		gates.Authenticator = validAPIKeyAuth()
	}
	if gates.Authorizer == nil {
		gates.Authorizer = allowAuthorizer()
	}
	gates.ModuleGate = svc
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: gates})
	if err := api.RegisterWithServices(reg, nil, svc); err != nil {
		t.Fatalf("RegisterWithServices: %v", err)
	}
	h := httpx.New(httpx.Options{}).Wrap(reg)
	return h, reg, svc
}

func settingsDoc(t *testing.T, reg *httpx.Registry) *contract.Document {
	t.Helper()
	doc, err := contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatalf("contract.DocumentOf: %v", err)
	}
	return doc
}

func validateSettingsResponse(t *testing.T, doc *contract.Document, method, path string, rec *httptest.ResponseRecorder) core.Envelope {
	t.Helper()
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, rec.Body.String())
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("envelope invalid: %v env=%+v", err, env)
	}
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: method, Path: path, Status: rec.Code,
		ContentType: rec.Header().Get("Content-Type"),
		Body:        rec.Body.Bytes(), Headers: rec.Header(),
	}); err != nil {
		t.Fatalf("ValidateResponse %s %s %d: %v body=%s", method, path, rec.Code, err, rec.Body.String())
	}
	return env
}

func doSettingsRequest(h http.Handler, method, target string, body string, headers map[string]string, extraHeaders ...string) *httptest.ResponseRecorder {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://example.test"+target, reader)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for i := 0; i+1 < len(extraHeaders); i += 2 {
		req.Header.Add(extraHeaders[i], extraHeaders[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSettingsHandlersContractResponsesAndConcurrency(t *testing.T) {
	h, reg, _ := newSettingsTestRegistry(t, httpx.GateServices{})
	doc := settingsDoc(t, reg)
	auth := map[string]string{"Authorization": "Bearer cnx_test"}

	// 未认证 GET -> 401 UNAUTHENTICATED（session_or_api_key 发 Bearer 挑战）。
	rec := doSettingsRequest(h, http.MethodGet, "/api/v1/settings", "", nil)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("unauth GET settings = %d challenge=%q body=%s", rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
	}
	if env := validateSettingsResponse(t, doc, http.MethodGet, "/api/v1/settings", rec); env.Code != core.CodeUnauthenticated {
		t.Fatalf("unauth envelope = %+v", env)
	}

	// 已认证 GET：默认文档模式 + version 1 + 强 ETag。
	rec = doSettingsRequest(h, http.MethodGet, "/api/v1/settings", "", auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings = %d body=%s", rec.Code, rec.Body.String())
	}
	if etag := rec.Header().Get("ETag"); etag != `"1"` {
		t.Fatalf("GET settings ETag = %q, want \"1\"", etag)
	}
	env := validateSettingsResponse(t, doc, http.MethodGet, "/api/v1/settings", rec)
	var view settings.View
	if err := json.Unmarshal(env.Data, &view); err != nil {
		t.Fatalf("decode settings view: %v", err)
	}
	if view.Version != 1 || view.SystemName != "Containix" || view.DefaultLocale != "en" || view.RegistrationEnabled ||
		view.Modules != settings.DefaultModules() || view.Theme.Radius != 6 || view.LogoURL != "" {
		t.Fatalf("default view = %+v", view)
	}

	// 公开设置：匿名 200，固定 6 字段白名单，不泄露内部字段/路径。
	rec = doSettingsRequest(h, http.MethodGet, "/api/v1/settings/public", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET public settings = %d body=%s", rec.Code, rec.Body.String())
	}
	env = validateSettingsResponse(t, doc, http.MethodGet, "/api/v1/settings/public", rec)
	var pubMap map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &pubMap); err != nil {
		t.Fatalf("decode public data: %v", err)
	}
	if len(pubMap) != 6 {
		t.Fatalf("public data keys = %v, want exactly 6", pubMap)
	}
	for _, key := range []string{"system_name", "logo_url", "default_locale", "registration_enabled", "theme", "login"} {
		if _, ok := pubMap[key]; !ok {
			t.Fatalf("public data missing %q: %s", key, env.Data)
		}
	}
	for _, forbidden := range []string{"modules", "security", "agent", "updated_by", "logo_path", "background_path"} {
		if strings.Contains(string(env.Data), `"`+forbidden+`"`) {
			t.Fatalf("public data leaked %q: %s", forbidden, env.Data)
		}
	}
	var defaultPublic settings.Public
	if err := json.Unmarshal(env.Data, &defaultPublic); err != nil {
		t.Fatalf("decode default public data: %v", err)
	}
	if defaultPublic.RegistrationEnabled {
		t.Fatalf("default public registration_enabled = true, want false: %s", env.Data)
	}

	// 未知查询参数 -> 422 VALIDATION_ERROR（字段 unknown_parameter）。
	rec = doSettingsRequest(h, http.MethodGet, "/api/v1/settings?bogus=1", "", auth)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("GET settings unknown query = %d body=%s", rec.Code, rec.Body.String())
	}
	env = validateSettingsResponse(t, doc, http.MethodGet, "/api/v1/settings", rec)
	fields := envelopeFields(t, env)
	if len(fields) != 1 || fields[0].Field != "bogus" || fields[0].Code != core.FieldUnknownParameter {
		t.Fatalf("unknown query fields = %+v", fields)
	}

	// PATCH 未认证 -> 401。
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":"X"}`, map[string]string{
		"Content-Type": "application/json", "If-Match": `"1"`,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth PATCH = %d body=%s", rec.Code, rec.Body.String())
	}
	validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec)

	patchHeaders := func(ifMatch string, extra ...string) map[string]string {
		hdrs := map[string]string{
			"Authorization": "Bearer cnx_test",
			"Content-Type":  "application/json",
		}
		if ifMatch != "" {
			hdrs["If-Match"] = ifMatch
		}
		return hdrs
	}

	// 缺失 If-Match -> 428 PRECONDITION_REQUIRED。
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":"X"}`, patchHeaders(""))
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("PATCH missing If-Match = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec); env.Code != core.CodePreconditionRequired {
		t.Fatalf("missing If-Match envelope = %+v", env)
	}

	// 非法 If-Match 形态：弱标签、*、多值头、非数字 -> 412 PRECONDITION_FAILED。
	for _, bad := range []string{`W/"1"`, `*`, `"abc"`, `"0"`, `1`} {
		rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":"X"}`, patchHeaders(bad))
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("PATCH invalid If-Match %q = %d body=%s", bad, rec.Code, rec.Body.String())
		}
		if env := validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec); env.Code != core.CodePreconditionFailed {
			t.Fatalf("invalid If-Match %q envelope = %+v", bad, env)
		}
	}
	// 多值 If-Match 头（两个头值）-> 412。
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":"X"}`,
		map[string]string{"Authorization": "Bearer cnx_test", "Content-Type": "application/json"},
		"If-Match", `"1"`, "If-Match", `"2"`)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("PATCH multiple If-Match = %d body=%s", rec.Code, rec.Body.String())
	}

	// 合法但不匹配当前版本 -> 409 VERSION_CONFLICT + data.current_version。
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":"X"}`, patchHeaders(`"9"`))
	if rec.Code != http.StatusConflict {
		t.Fatalf("PATCH version mismatch = %d body=%s", rec.Code, rec.Body.String())
	}
	env = validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec)
	if env.Code != core.CodeVersionConflict {
		t.Fatalf("version mismatch envelope = %+v", env)
	}
	if !strings.Contains(string(env.Data), `"current_version":1`) {
		t.Fatalf("version conflict data = %s", env.Data)
	}

	// Content-Type 缺失/不支持 -> 415；非法 JSON -> 400；未知/只读字段 -> 422。
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":"X"}`, map[string]string{
		"Authorization": auth["Authorization"], "Content-Type": "text/plain", "If-Match": `"1"`,
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("PATCH bad content-type = %d body=%s", rec.Code, rec.Body.String())
	}
	validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec)
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":`, patchHeaders(`"1"`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PATCH malformed JSON = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec); env.Code != core.CodeInvalidRequest {
		t.Fatalf("malformed JSON envelope = %+v", env)
	}
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"logo_path":"branding/a.png","modules":{"bogus":true}}`, patchHeaders(`"1"`))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH invalid fields = %d body=%s", rec.Code, rec.Body.String())
	}
	env = validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec)
	fields = envelopeFields(t, env)
	if len(fields) != 2 || fields[0].Field != "logo_path" || fields[0].Code != core.FieldNotAllowed ||
		fields[1].Field != "modules.bogus" || fields[1].Code != core.FieldUnknownField {
		t.Fatalf("validation fields = %+v", fields)
	}

	// 正确 If-Match 更新成功：200 + 新 version/ETag + 完整响应契约校验。
	body := `{
		"system_name": "Acme",
		"default_locale": "zh-CN",
		"theme": {"primary_light": "#112233", "primary_dark": "#445566", "radius": 4},
		"login": {"title": "Acme Login", "subtitle": "Sub", "footer": "Foot"},
		"security": {"single_session": true, "otp_enabled": true},
		"modules": {"helm": true, "notifications": true}
	}`
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", body, patchHeaders(`"1"`))
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH success = %d body=%s", rec.Code, rec.Body.String())
	}
	if etag := rec.Header().Get("ETag"); etag != `"2"` {
		t.Fatalf("PATCH success ETag = %q, want \"2\"", etag)
	}
	env = validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec)
	var updated settings.View
	if err := json.Unmarshal(env.Data, &updated); err != nil {
		t.Fatalf("decode updated view: %v", err)
	}
	if updated.Version != 2 || updated.SystemName != "Acme" || updated.DefaultLocale != "zh-CN" ||
		updated.RegistrationEnabled || updated.Security.RegistrationEnabled ||
		updated.Security.SingleSession != true || updated.Security.OTPEnabled != true ||
		updated.Modules.Helm != true || updated.Modules.Notifications != true ||
		updated.Theme != (settings.Theme{PrimaryLight: "#112233", PrimaryDark: "#445566", Radius: 4}) ||
		updated.Login.Title != "Acme Login" || updated.Login.Subtitle != "Sub" || updated.Login.Footer != "Foot" {
		t.Fatalf("updated view = %+v", updated)
	}
	if updated.UpdatedBy == nil || *updated.UpdatedBy != "k1" {
		t.Fatalf("updated_by = %v, want actor k1", updated.UpdatedBy)
	}

	// 过期 If-Match -> 409 current_version=2。
	rec = doSettingsRequest(h, http.MethodPatch, "/api/v1/settings", `{"system_name":"Stale"}`, patchHeaders(`"1"`))
	if rec.Code != http.StatusConflict {
		t.Fatalf("PATCH stale = %d body=%s", rec.Code, rec.Body.String())
	}
	env = validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec)
	if !strings.Contains(string(env.Data), `"current_version":2`) {
		t.Fatalf("stale conflict data = %s", env.Data)
	}

	// GET 反映更新后版本/ETag/文档。
	rec = doSettingsRequest(h, http.MethodGet, "/api/v1/settings", "", auth)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("GET after update = %d ETag=%q body=%s", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}
	env = validateSettingsResponse(t, doc, http.MethodGet, "/api/v1/settings", rec)
	var got settings.View
	if err := json.Unmarshal(env.Data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 2 || got.SystemName != "Acme" || got.Modules.Helm != true {
		t.Fatalf("GET after update view = %+v", got)
	}

	// 公开设置同步更新但保持 6 字段白名单。
	rec = doSettingsRequest(h, http.MethodGet, "/api/v1/settings/public", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET public after update = %d body=%s", rec.Code, rec.Body.String())
	}
	env = validateSettingsResponse(t, doc, http.MethodGet, "/api/v1/settings/public", rec)
	var pub settings.Public
	if err := json.Unmarshal(env.Data, &pub); err != nil {
		t.Fatal(err)
	}
	if pub.SystemName != "Acme" || pub.DefaultLocale != "zh-CN" || pub.RegistrationEnabled ||
		pub.Theme != updated.Theme || pub.Login.Title != "Acme Login" || pub.Login.Subtitle != "Sub" || pub.Login.Footer != "Foot" {
		t.Fatalf("public after update = %+v", pub)
	}
	if strings.Contains(string(env.Data), `"helm"`) || strings.Contains(string(env.Data), `"security"`) ||
		strings.Contains(string(env.Data), `"background_path"`) || strings.Contains(string(env.Data), `"updated_by"`) {
		t.Fatalf("public after update leaked: %s", env.Data)
	}

	// HEAD 隐式映射：无响应体但保留 ETag。
	rec = doSettingsRequest(h, http.MethodHead, "/api/v1/settings", "", auth)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("HEAD settings = %d body=%q ETag=%q", rec.Code, rec.Body.String(), rec.Header().Get("ETag"))
	}
}

func TestSettingsSessionCSRFAndDenialAudit(t *testing.T) {
	allow := true
	audit := &auditRecorder{}
	h, reg, _ := newSettingsTestRegistry(t, httpx.GateServices{
		Authenticator: validSessionAuth(),
		Authorizer:    allowAuthorizer(),
		CSRFValidator: csrfValidatorFunc(func(context.Context, *http.Request, httpx.Principal) bool { return allow }),
		AuditSink:     audit,
	})
	doc := settingsDoc(t, reg)
	headers := map[string]string{
		"Content-Type": "application/json",
		"If-Match":     `"1"`,
		"Origin":       "http://example.test",
	}
	// session 路由写方法必须过 CSRF；校验失败 403 CSRF_FAILED 不写成功。
	allow = false
	req := httptest.NewRequest(http.MethodPatch, "http://example.test/api/v1/settings", strings.NewReader(`{"system_name":"Acme"}`))
	req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "session-secret"})
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("PATCH without valid CSRF = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec); env.Code != core.CodeCSRFailed {
		t.Fatalf("CSRF failure envelope = %+v", env)
	}
	// 合法 CSRF 成功且 actor 为会话用户。
	allow = true
	req = httptest.NewRequest(http.MethodPatch, "http://example.test/api/v1/settings", strings.NewReader(`{"system_name":"Acme"}`))
	req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "session-secret"})
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH with CSRF = %d body=%s", rec.Code, rec.Body.String())
	}
	env := validateSettingsResponse(t, doc, http.MethodPatch, "/api/v1/settings", rec)
	var view settings.View
	if err := json.Unmarshal(env.Data, &view); err != nil {
		t.Fatal(err)
	}
	if view.Version != 2 || view.UpdatedBy == nil || *view.UpdatedBy != "u1" || view.RegistrationEnabled {
		t.Fatalf("session update view = %+v", view)
	}

	// 授权拒绝按 audit token 写 denied 事件。
	denyAuthz := authorizerFunc{authorize: func(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) error {
		return core.New(core.CodeForbidden)
	}}
	hDeny, regDeny, _ := newSettingsTestRegistry(t, httpx.GateServices{
		Authenticator: validAPIKeyAuth(),
		Authorizer:    denyAuthz,
		AuditSink:     audit,
	})
	rec = doSettingsRequest(hDeny, http.MethodGet, "/api/v1/settings", "", map[string]string{"Authorization": "Bearer cnx_test"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied GET settings = %d body=%s", rec.Code, rec.Body.String())
	}
	validateSettingsResponse(t, settingsDoc(t, regDeny), http.MethodGet, "/api/v1/settings", rec)
	events := audit.events
	if len(events) != 2 || events[0].Outcome != "csrf_failed" || events[0].RouteID != api.RouteIDSettingsUpdate ||
		events[1].Outcome != "denied" || events[1].RouteID != api.RouteIDSettingsGet || events[1].Principal.ActorID != "k1" {
		t.Fatalf("settings denial audit = %+v", events)
	}
}

func TestSettingsModuleGateBeforeAuthAndRateLimit(t *testing.T) {
	gatedMeta := httpx.RouteMeta{
		ID: "api.gated.probe", OperationID: "getGatedProbe", Method: http.MethodGet, Path: "/api/v1/gated-probe",
		Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthAPIKey, Module: "modules.notifications",
		Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitAPIDefault,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	authCalls := 0
	ratelimiter := &countingRateLimiter{}
	handlerCalls := 0
	st := testdb.SQLite(t).Open(t)
	svc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
		Authenticator: authFunc(func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
			authCalls++
			if r.Header.Get("Authorization") == "Bearer cnx_test" && mode == httpx.AuthMethodAPIKey {
				return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
			}
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}),
		Authorizer:  allowAuthorizer(),
		ModuleGate:  svc,
		RateLimiter: ratelimiter,
	}})
	if err := reg.Register(gatedMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalls++
		w.WriteHeader(http.StatusOK)
	})); err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{}).Wrap(reg)

	// 默认所有模块关闭：认证前 404，限流/认证/handler 均不执行，响应与未注册路由一致。
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/gated-probe", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("module disabled gated = %d body=%s", rec.Code, rec.Body.String())
	}
	var disabledEnv core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &disabledEnv); err != nil {
		t.Fatal(err)
	}
	if disabledEnv.Code != core.CodeNotFound || disabledEnv.Message != "Not found." || len(disabledEnv.Data) != 0 {
		t.Fatalf("disabled gated envelope = %+v body=%s", disabledEnv, rec.Body.String())
	}
	if pre, principal := ratelimiter.counts(); pre != 0 || principal != 0 {
		t.Fatalf("rate limiter ran before module gate: pre=%d principal=%d", pre, principal)
	}
	if authCalls != 0 || handlerCalls != 0 {
		t.Fatalf("auth/handler ran before module gate: auth=%d handler=%d", authCalls, handlerCalls)
	}
	// 与未知路由相同状态/错误码/message/no data（仅 request_id/timestamp 可不同）。
	unknown := httptest.NewRecorder()
	h.ServeHTTP(unknown, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/does-not-exist", nil))
	var unknownEnv core.Envelope
	if err := json.Unmarshal(unknown.Body.Bytes(), &unknownEnv); err != nil {
		t.Fatalf("decode unknown route envelope: %v body=%s", err, unknown.Body.String())
	}
	if unknown.Code != rec.Code || unknownEnv.Code != disabledEnv.Code || unknownEnv.Message != disabledEnv.Message ||
		len(unknownEnv.Data) != 0 || len(disabledEnv.Data) != 0 {
		t.Fatalf("module 404 differs from unknown route: disabled=%d/%+v unknown=%d/%+v",
			rec.Code, disabledEnv, unknown.Code, unknownEnv)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != core.ContentTypeJSON {
		t.Fatalf("module 404 headers = %v", rec.Header())
	}

	// 开启 modules.notifications 后门控通过，阶段一限流与认证真正执行。
	if _, appErr := svc.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{Modules: map[string]bool{settings.ModuleNotifications: true}},
	}); appErr != nil {
		t.Fatalf("enable notifications: %v", appErr)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/gated-probe", nil)
	req.Header.Set("Authorization", "Bearer cnx_test")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || handlerCalls != 1 {
		t.Fatalf("module enabled gated = %d handlerCalls=%d body=%s", rec.Code, handlerCalls, rec.Body.String())
	}
	if pre, principal := ratelimiter.counts(); pre != 1 || principal != 1 {
		t.Fatalf("rate limiter counts after enable = pre %d principal %d, want 1/1", pre, principal)
	}
	if authCalls != 1 {
		t.Fatalf("authCalls after enable = %d, want 1", authCalls)
	}

	// 读取失败（Store 关闭）同样在认证/限流前 fail-closed 404。
	closedStore := testdb.SQLite(t).Open(t)
	closedSvc, err := settings.NewService(closedStore)
	if err != nil {
		t.Fatal(err)
	}
	if err := closedStore.Close(); err != nil {
		t.Fatal(err)
	}
	authCalls = 0
	handlerCalls = 0
	brokenRL := &countingRateLimiter{}
	brokenReg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
		Authenticator: authFunc(func(context.Context, *http.Request, httpx.RouteMeta, httpx.AuthMethod) (httpx.Principal, error) {
			authCalls++
			return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
		}),
		Authorizer:  allowAuthorizer(),
		ModuleGate:  closedSvc,
		RateLimiter: brokenRL,
	}})
	if err := brokenReg.Register(gatedMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalls++
		w.WriteHeader(http.StatusOK)
	})); err != nil {
		t.Fatal(err)
	}
	brokenH := httpx.New(httpx.Options{}).Wrap(brokenReg)
	rec = httptest.NewRecorder()
	brokenH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/gated-probe", nil))
	if rec.Code != http.StatusNotFound || authCalls != 0 || handlerCalls != 0 {
		t.Fatalf("closed-store gate = %d auth=%d handler=%d body=%s", rec.Code, authCalls, handlerCalls, rec.Body.String())
	}
	if pre, principal := brokenRL.counts(); pre != 0 || principal != 0 {
		t.Fatalf("closed-store gate rate limiter ran: %d/%d", pre, principal)
	}
}

func TestSettingsCorruptDocumentFailsClosedAtAPI(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	svc, err := settings.NewService(st)
	if err != nil {
		t.Fatalf("settings.NewService: %v", err)
	}
	const corrupt = `{"system_name":null,"default_locale":null,"registration_enabled":null,"theme":{"primary_light":null,"primary_dark":null,"radius":null},"login":{"title":null},"security":{"registration_enabled":null,"single_session":null,"otp_enabled":null},"modules":{"helm":null}}`
	if _, err := st.Exec(context.Background(), `INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at)
		VALUES (1, 1, ?, 'test', 1, 1)`, corrupt); err != nil {
		t.Fatalf("seed corrupt document: %v", err)
	}
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
		Authenticator: validAPIKeyAuth(),
		Authorizer:    allowAuthorizer(),
		ModuleGate:    svc,
		RateLimiter:   &countingRateLimiter{},
	}})
	if err := api.RegisterWithServices(reg, nil, svc); err != nil {
		t.Fatalf("RegisterWithServices: %v", err)
	}
	h := httpx.New(httpx.Options{}).Wrap(reg)
	doc := settingsDoc(t, reg)
	auth := map[string]string{"Authorization": "Bearer cnx_test"}

	checkInternalError := func(method, path, body string, headers map[string]string) {
		t.Helper()
		rec := doSettingsRequest(h, method, path, body, headers)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s %s corrupt document = %d, want 500 body=%s", method, path, rec.Code, rec.Body.String())
		}
		env := validateSettingsResponse(t, doc, method, path, rec)
		if env.Code != core.CodeInternalError {
			t.Fatalf("%s %s corrupt document envelope = %+v", method, path, env)
		}
	}
	checkInternalError(http.MethodGet, "/api/v1/settings", "", auth)
	checkInternalError(http.MethodGet, "/api/v1/settings/public", "", nil)
	checkInternalError(http.MethodPatch, "/api/v1/settings", `{"system_name":"Should Not Apply"}`, map[string]string{
		"Authorization": "Bearer cnx_test", "Content-Type": "application/json", "If-Match": `"1"`,
	})

	var stored string
	if err := st.QueryRow(context.Background(), `SELECT document FROM system_settings WHERE id = 1`).Scan(&stored); err != nil {
		t.Fatalf("read stored document: %v", err)
	}
	if stored != corrupt {
		t.Fatalf("corrupt document overwritten: got %q want %q", stored, corrupt)
	}
	if enabled, err := svc.Enabled(context.Background(), "modules.helm"); enabled || err == nil {
		t.Fatalf("ModuleGate corrupt document = (%v, %v), want fail-closed", enabled, err)
	}
}

func TestSettingsWithoutInjectedServiceFailsClosed(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
		Authenticator: validAPIKeyAuth(),
		Authorizer:    allowAuthorizer(),
	}})
	if err := api.Register(reg); err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{}).Wrap(reg)
	for _, tc := range []struct {
		method, path, body string
		headers            map[string]string
		want               int
	}{
		{http.MethodGet, "/api/v1/settings", "", map[string]string{"Authorization": "Bearer cnx_test"}, http.StatusServiceUnavailable},
		{http.MethodGet, "/api/v1/settings/public", "", nil, http.StatusServiceUnavailable},
		{http.MethodPatch, "/api/v1/settings", `{"system_name":"X"}`, map[string]string{
			"Authorization": "Bearer cnx_test", "Content-Type": "application/json", "If-Match": `"1"`,
		}, http.StatusServiceUnavailable},
	} {
		rec := doSettingsRequest(h, tc.method, tc.path, tc.body, tc.headers)
		if rec.Code != tc.want {
			t.Fatalf("%s %s without service = %d, want %d body=%s", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}
}
