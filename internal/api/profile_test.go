package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type profileAuditRecorder struct {
	mu     sync.Mutex
	events []identity.AuditEvent
}

func (a *profileAuditRecorder) Record(_ context.Context, event identity.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	details := make(map[string]any, len(event.Details))
	for k, v := range event.Details {
		details[k] = v
	}
	event.Details = details
	a.events = append(a.events, event)
	return nil
}

func (a *profileAuditRecorder) snapshot() []identity.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]identity.AuditEvent(nil), a.events...)
}

func (a *profileAuditRecorder) reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = nil
}

type profileTestServer struct {
	t          *testing.T
	ctx        context.Context
	st         *store.Store
	avatar     *storage.Store
	avatarRoot string
	svc        *identity.Service
	reg        *httpx.Registry
	handler    http.Handler
	audit      *profileAuditRecorder
	gwAudit    *auditRecorder
}

func newProfileTestServer(t *testing.T, st *store.Store, idOpts ...identity.Option) *profileTestServer {
	t.Helper()
	root := t.TempDir()
	avatar, err := storage.New(root)
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	t.Cleanup(func() { _ = avatar.Close() })
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatalf("crypto.NewDefaultSuite: %v", err)
	}
	audit := &profileAuditRecorder{}
	opts := []identity.Option{
		identity.WithAvatarStore(avatar),
		identity.WithAuditSink(audit),
	}
	opts = append(opts, idOpts...)
	svc, err := identity.New(st, suite, opts...)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	gwAudit := &auditRecorder{}
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Services: httpx.GateServices{
			Authenticator: svc,
			CSRFValidator: identity.CSRFValidator{},
			AuditSink:     gwAudit,
		},
	})
	if err := api.RegisterWithIdentity(reg, svc); err != nil {
		t.Fatalf("api.RegisterWithIdentity: %v", err)
	}
	handler := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	return &profileTestServer{
		t: t, ctx: context.Background(), st: st, avatar: avatar, avatarRoot: root,
		svc: svc, reg: reg, handler: handler, audit: audit, gwAudit: gwAudit,
	}
}

func (s *profileTestServer) queryInt(query string, args ...any) int64 {
	s.t.Helper()
	var n int64
	if err := s.st.QueryRow(s.ctx, query, args...).Scan(&n); err != nil {
		s.t.Fatalf("queryInt(%q): %v", query, err)
	}
	return n
}

func newSQLiteProfileServer(t *testing.T, idOpts ...identity.Option) *profileTestServer {
	t.Helper()
	db := testdb.SQLite(t)
	return newProfileTestServer(t, db.Open(t), idOpts...)
}

func (s *profileTestServer) writeSettings(document string) {
	s.t.Helper()
	now := store.CurrentMillisExpr(s.st.Dialect())
	if _, err := s.st.Exec(s.ctx,
		"INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at) VALUES (1, 1, ?, 'test', "+now+", "+now+") ON CONFLICT(id) DO UPDATE SET document=excluded.document",
		document); err != nil {
		s.t.Fatalf("write settings: %v", err)
	}
}

func (s *profileTestServer) createUser(email, password, display string) (identity.User, identity.Session) {
	s.t.Helper()
	s.writeSettings(`{"security":{"registration_enabled":true}}`)
	reg, appErr := s.svc.Register(s.ctx, identity.RegisterInput{Email: email, Password: password, DisplayName: display})
	if appErr != nil {
		s.t.Fatalf("register %s: %v", email, appErr)
	}
	login, appErr := s.svc.Login(s.ctx, email, password)
	if appErr != nil || login.Session == nil {
		s.t.Fatalf("login %s: %+v err=%v", email, login, appErr)
	}
	return reg.User, *login.Session
}

func sessionAuthCookies(session identity.Session) ([]*http.Cookie, string) {
	csrf := identity.SessionCSRFToken(session.Token)
	return []*http.Cookie{
		{Name: identity.SessionCookieName, Value: session.Token},
		{Name: identity.CSRFCookieName, Value: csrf},
	}, csrf
}

type profileRequestOptions struct {
	body        []byte
	contentType string
	cookies     []*http.Cookie
	csrfHeader  string
	origin      string
	headers     map[string]string
}

func (s *profileTestServer) do(method, path string, opts profileRequestOptions) *httptest.ResponseRecorder {
	s.t.Helper()
	var body io.Reader
	if opts.body != nil {
		body = bytes.NewReader(opts.body)
	}
	req := httptest.NewRequest(method, "http://app.example.com"+path, body)
	if opts.contentType != "" {
		req.Header.Set("Content-Type", opts.contentType)
	}
	for _, c := range opts.cookies {
		req.AddCookie(c)
	}
	if opts.csrfHeader != "" {
		req.Header.Set(identity.CSRFHeaderName, opts.csrfHeader)
	}
	if opts.origin != "" {
		req.Header.Set("Origin", opts.origin)
	}
	for k, v := range opts.headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func validateProfileContractResponse(t *testing.T, doc *contract.Document, method, path string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: method, Path: path, Status: rec.Code,
		ContentType: rec.Header().Get("Content-Type"),
		Body:        rec.Body.Bytes(), Headers: rec.Header(),
	}); err != nil {
		t.Fatalf("%s %s -> %d violates OpenAPI contract: %v body=%s", method, path, rec.Code, err, rec.Body.String())
	}
}

func assertFileJSONError(t *testing.T, rec *httptest.ResponseRecorder, status int, code core.Code) core.Envelope {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("file error status = %d, want %d body=%s", rec.Code, status, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != core.ContentTypeJSON ||
		rec.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("file error headers = %v", rec.Header())
	}
	env := decodeAPIEnvelope(t, rec)
	if env.Success || env.Code != code {
		t.Fatalf("file error envelope = %+v, want code %s", env, code)
	}
	return env
}

func profileContractDoc(t *testing.T, s *profileTestServer) *contract.Document {
	t.Helper()
	if problems := contract.Default.CheckRouteCoverage(s.reg.Snapshot()); len(problems) != 0 {
		t.Fatalf("route/descriptor coverage problems: %v", problems)
	}
	doc, err := contract.DocumentOf(s.reg.Snapshot())
	if err != nil {
		t.Fatalf("contract.DocumentOf: %v", err)
	}
	return doc
}

func makeProfilePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 5), G: uint8(y * 7), B: uint8((x + y) * 3), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func makeProfileJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x * 7), G: uint8(y * 9), B: uint8((x + y) * 5), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func profilePNGChunk(typ string, data []byte) []byte {
	var out bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	out.Write(lenBuf[:])
	out.WriteString(typ)
	out.Write(data)
	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte(typ))
	_, _ = crc.Write(data)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
	out.Write(crcBuf[:])
	return out.Bytes()
}

func profilePNGWithChunk(t *testing.T, data []byte, typ string, payload []byte) []byte {
	t.Helper()
	sig := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}
	iend := bytes.LastIndex(data, []byte("IEND")) - 4
	if iend < len(sig) {
		t.Fatal("IEND not found")
	}
	out := make([]byte, 0, len(data)+len(payload)+12)
	out = append(out, data[:iend]...)
	out = append(out, profilePNGChunk(typ, payload)...)
	out = append(out, data[iend:]...)
	return out
}

func TestProfileRouteMetadataAndOpenAPIRegistration(t *testing.T) {
	s := newSQLiteProfileServer(t)
	metas := map[string]httpx.RouteMeta{}
	for _, meta := range s.reg.Snapshot() {
		metas[meta.ID] = meta
	}
	type expect struct {
		id, op, method, path string
		auth                 httpx.MetaAuth
		scope                httpx.MetaScope
		csrf                 httpx.MetaCSRF
		rate                 httpx.MetaRateLimit
		concurrency          httpx.MetaConcurrency
		audit                []string
		inOpenAPI            bool
		surface              httpx.MetaSurface
	}
	cases := []expect{
		{api.RouteIDProfileUpdate, api.OperationProfileUpdate, http.MethodPatch, "/api/v1/profile", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, true, httpx.MetaSurfaceAPI},
		{api.RouteIDProfilePassword, api.OperationProfilePassword, http.MethodPost, "/api/v1/profile/password", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, httpx.MetaConcurrencyNone, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, true, httpx.MetaSurfaceAPI},
		{api.RouteIDProfileAvatarUpload, api.OperationProfileAvatarUpload, http.MethodPost, "/api/v1/profile/avatar", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, true, httpx.MetaSurfaceAPI},
		{api.RouteIDProfileAvatarDelete, api.OperationProfileAvatarDelete, http.MethodDelete, "/api/v1/profile/avatar", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, true, httpx.MetaSurfaceAPI},
		{api.RouteIDFileAvatarGet, "", http.MethodGet, "/files/avatars/{name}", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, httpx.MetaConcurrencyNone, []string{httpx.AuditTokenNone}, false, httpx.MetaSurfaceFragment},
	}
	for _, tc := range cases {
		meta, ok := metas[tc.id]
		if !ok {
			t.Fatalf("route %q not registered", tc.id)
		}
		if err := meta.Validate(); err != nil {
			t.Fatalf("route %q invalid: %v", tc.id, err)
		}
		if meta.OperationID != tc.op || meta.Method != tc.method || meta.Path != tc.path ||
			meta.Auth != tc.auth || meta.Scope != tc.scope || meta.CSRF != tc.csrf ||
			meta.RateLimit != tc.rate || meta.Concurrency != tc.concurrency ||
			meta.Surface != tc.surface || meta.Module != "" || meta.Permission != "" ||
			meta.Elevation != httpx.MetaElevationNone || meta.Idempotency != httpx.MetaIdempotencyNone ||
			strings.Join(meta.Audit, ",") != strings.Join(tc.audit, ",") || meta.InOpenAPI() != tc.inOpenAPI {
			t.Fatalf("route %q metadata drifted: %+v", tc.id, meta)
		}
	}
	doc := profileContractDoc(t, s)
	for _, path := range []string{"/api/v1/profile", "/api/v1/profile/password", "/api/v1/profile/avatar"} {
		if _, ok := doc.Paths[path]; !ok {
			t.Fatalf("OpenAPI missing %s", path)
		}
	}
	if _, ok := doc.Paths["/files/avatars/{name}"]; ok {
		t.Fatal("non-/api/v1 file route must not enter public OpenAPI")
	}
	// AuthUser 扩展字段进入 OpenAPI（可空必填）。
	props := doc.Components.Schemas["AuthUser"]["properties"].(map[string]any)
	for _, field := range []string{"avatar_key", "avatar_url"} {
		prop, ok := props[field].(contract.Schema)
		if !ok {
			t.Fatalf("AuthUser missing %s: %v", field, props[field])
		}
		types, _ := prop["type"].([]string)
		if len(types) != 2 || types[0] != "string" || types[1] != "null" {
			t.Fatalf("AuthUser.%s type = %v, want nullable string", field, prop["type"])
		}
	}
}

func TestProfileAPIAuthCSRFStrictJSONAndPrecondition(t *testing.T) {
	s := newSQLiteProfileServer(t)
	owner, ownerSession := s.createUser("Owner@Example.COM", "correct horse battery staple", "Owner")
	_, otherSession := s.createUser("other@example.com", "correct horse battery staple", "Other")
	ownerCookies, ownerCSRF := sessionAuthCookies(ownerSession)
	doc := profileContractDoc(t, s)
	ownerID := owner.ID

	// 未认证 / 混合凭据 / API Key 单独请求一律 401，无 Bearer 挑战（session 路由）。
	unauthCases := []struct {
		method, path string
		opts         profileRequestOptions
	}{
		{http.MethodPatch, "/api/v1/profile", profileRequestOptions{body: []byte(`{}`), contentType: "application/json"}},
		{http.MethodPost, "/api/v1/profile/password", profileRequestOptions{body: []byte(`{}`), contentType: "application/json"}},
		{http.MethodPost, "/api/v1/profile/avatar", profileRequestOptions{body: makeProfilePNG(t, 8, 8), contentType: "image/png"}},
		{http.MethodDelete, "/api/v1/profile/avatar", profileRequestOptions{}},
		{http.MethodPatch, "/api/v1/profile", profileRequestOptions{body: []byte(`{}`), contentType: "application/json", cookies: ownerCookies, headers: map[string]string{"Authorization": "Bearer cnx_test"}}},
		{http.MethodPatch, "/api/v1/profile", profileRequestOptions{body: []byte(`{}`), contentType: "application/json", headers: map[string]string{"Authorization": "Bearer cnx_test"}}},
	}
	for i, tc := range unauthCases {
		rec := s.do(tc.method, tc.path, tc.opts)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("unauth case %d %s %s = %d headers=%v body=%s", i, tc.method, tc.path, rec.Code, rec.Header(), rec.Body.String())
		}
		if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
			t.Fatalf("unauth case %d envelope = %+v", i, env)
		}
		if i < 4 {
			validateProfileContractResponse(t, doc, tc.method, tc.path, rec)
		}
	}

	// CSRF/Origin：缺失/错误 Cookie/错误 Origin 均 403 CSRF_FAILED 且不写库。
	wrongCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: ownerSession.Token},
		{Name: identity.CSRFCookieName, Value: identity.SessionCSRFToken("other-session-seed")},
	}
	csrfCases := []profileRequestOptions{
		{body: []byte(`{"display_name":"Hacked"}`), contentType: "application/json", cookies: ownerCookies},
		{body: []byte(`{"display_name":"Hacked"}`), contentType: "application/json", cookies: ownerCookies, csrfHeader: "wrong"},
		{body: []byte(`{"display_name":"Hacked"}`), contentType: "application/json", cookies: wrongCookies, csrfHeader: ownerCSRF},
		{body: []byte(`{"display_name":"Hacked"}`), contentType: "application/json", cookies: ownerCookies, csrfHeader: ownerCSRF, origin: "https://evil.example.com"},
		{body: []byte(`{"display_name":"Hacked"}`), contentType: "application/json", cookies: ownerCookies, csrfHeader: ownerCSRF, origin: "null"},
	}
	for i, opts := range csrfCases {
		rec := s.do(http.MethodPatch, "/api/v1/profile", opts)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("csrf case %d = %d body=%s", i, rec.Code, rec.Body.String())
		}
		if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeCSRFailed {
			t.Fatalf("csrf case %d envelope = %+v", i, env)
		}
		validateProfileContractResponse(t, doc, http.MethodPatch, "/api/v1/profile", rec)
	}
	for _, path := range []string{"/api/v1/profile/password", "/api/v1/profile/avatar"} {
		rec := s.do(http.MethodPost, path, profileRequestOptions{
			body: []byte(`{}`), contentType: "application/json", cookies: ownerCookies,
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s missing csrf = %d body=%s", path, rec.Code, rec.Body.String())
		}
	}
	if got := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	}); got.Code != http.StatusOK {
		t.Fatalf("session invalidated by CSRF failure: %d", got.Code)
	}

	// 严格 JSON / Content-Type / 未知字段（phone 无 schema 列）/ 未知查询 / 超限。
	authOpts := func(body string) profileRequestOptions {
		return profileRequestOptions{
			body: []byte(body), contentType: "application/json",
			cookies: ownerCookies, csrfHeader: ownerCSRF,
		}
	}
	strictCases := []struct {
		name       string
		opts       profileRequestOptions
		path       string
		status     int
		wantCode   core.Code
		wantField  string
		wantDetail core.FieldErrorCode
	}{
		{"missing_content_type", profileRequestOptions{body: []byte(`{}`), cookies: ownerCookies, csrfHeader: ownerCSRF}, "/api/v1/profile", 415, core.CodeUnsupportedMediaType, "", ""},
		{"unknown_phone", authOpts(`{"phone":"+123"}`), "/api/v1/profile", 422, core.CodeValidationError, "phone", core.FieldUnknownField},
		{"unknown_avatar_key", authOpts(`{"avatar_key":"avatars/x.png"}`), "/api/v1/profile", 422, core.CodeValidationError, "avatar_key", core.FieldUnknownField},
		{"null_email", authOpts(`{"email":null}`), "/api/v1/profile", 422, core.CodeValidationError, "email", core.FieldInvalidType},
		{"number_display", authOpts(`{"display_name":123}`), "/api/v1/profile", 422, core.CodeValidationError, "display_name", core.FieldInvalidType},
		{"top_level_null", authOpts(`null`), "/api/v1/profile", 422, core.CodeValidationError, "body", core.FieldInvalidType},
		{"top_level_array", authOpts(`[]`), "/api/v1/profile", 422, core.CodeValidationError, "body", core.FieldInvalidType},
		{"bad_json", authOpts(`{"email":`), "/api/v1/profile", 400, core.CodeInvalidRequest, "", ""},
		{"trailing_json", authOpts(`{} {}`), "/api/v1/profile", 400, core.CodeInvalidRequest, "", ""},
		{"unknown_query", profileRequestOptions{body: []byte(`{}`), contentType: "application/json", cookies: ownerCookies, csrfHeader: ownerCSRF}, "/api/v1/profile?foo=1", 422, core.CodeValidationError, "foo", core.FieldUnknownParameter},
		{"invalid_email", authOpts(`{"email":"not-an-email"}`), "/api/v1/profile", 422, core.CodeValidationError, "email", core.FieldInvalidFormat},
		{"long_display_name", authOpts(`{"display_name":"` + strings.Repeat("名", identity.MaxDisplayNameScalars+1) + `"}`), "/api/v1/profile", 422, core.CodeValidationError, "display_name", core.FieldTooLong},
	}
	for _, tc := range strictCases {
		rec := s.do(http.MethodPatch, tc.path, tc.opts)
		if rec.Code != tc.status {
			t.Fatalf("%s = %d want %d body=%s", tc.name, rec.Code, tc.status, rec.Body.String())
		}
		env := decodeAPIEnvelope(t, rec)
		if env.Code != tc.wantCode {
			t.Fatalf("%s envelope code = %s want %s", tc.name, env.Code, tc.wantCode)
		}
		if tc.wantField != "" {
			fields := envelopeFields(t, env)
			if len(fields) == 0 || fields[0].Field != tc.wantField || fields[0].Code != tc.wantDetail {
				t.Fatalf("%s fields = %+v", tc.name, fields)
			}
		}
		validateProfileContractResponse(t, doc, http.MethodPatch, "/api/v1/profile", rec)
	}
	// 超过 64 KiB 请求体 -> 413 PAYLOAD_TOO_LARGE。
	huge := `{"display_name":"` + strings.Repeat("a", 70*1024) + `"}`
	rec := s.do(http.MethodPatch, "/api/v1/profile", authOpts(huge))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized profile patch = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPatch, "/api/v1/profile", rec)

	// 成功更新：归一化/去空白，返回 AuthUser + ETag；GET /auth/me 复用同一资料与 ETag。
	rec = s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
		body:        []byte(`{"email":"  New.Owner@Example.COM ","display_name":"  New Owner  "}`),
		contentType: "application/json", cookies: ownerCookies, csrfHeader: ownerCSRF,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch profile = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPatch, "/api/v1/profile", rec)
	etag1 := rec.Header().Get("ETag")
	if etag1 == "" {
		t.Fatal("patch profile missing ETag")
	}
	var updated identity.User
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &updated); err != nil {
		t.Fatalf("decode updated user: %v", err)
	}
	if updated.Email != "new.owner@example.com" || updated.DisplayName != "New Owner" ||
		updated.AvatarKey != nil || updated.AvatarURL != nil || updated.ID != ownerID {
		t.Fatalf("updated user = %+v", updated)
	}
	recMe := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	})
	if recMe.Code != http.StatusOK || recMe.Header().Get("ETag") != etag1 {
		t.Fatalf("auth/me = %d ETag=%q want %q", recMe.Code, recMe.Header().Get("ETag"), etag1)
	}
	validateProfileContractResponse(t, doc, http.MethodGet, "/api/v1/auth/me", recMe)
	var meUser identity.User
	if err := json.Unmarshal(decodeAPIEnvelope(t, recMe).Data, &meUser); err != nil || meUser.Email != "new.owner@example.com" ||
		meUser.AvatarKey != nil || meUser.AvatarURL != nil {
		t.Fatalf("auth/me data = %+v err=%v", meUser, err)
	}
	if strings.Contains(recMe.Body.String(), "password_hash") || strings.Contains(recMe.Body.String(), ownerSession.Token) {
		t.Fatalf("auth/me leaked secrets: %s", recMe.Body.String())
	}

	// 邮箱冲突 409；If-Match 不匹配/非法 412；匹配 200。
	rec = s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
		body: []byte(`{"email":"OTHER@EXAMPLE.COM"}`), contentType: "application/json",
		cookies: ownerCookies, csrfHeader: ownerCSRF,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("email conflict = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPatch, "/api/v1/profile", rec)
	for _, bad := range []string{`"wrong"`, `*`, `W/"weak"`, `"a","b"`, ``} {
		rec = s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
			body: []byte(`{"display_name":"Precondition"}`), contentType: "application/json",
			cookies: ownerCookies, csrfHeader: ownerCSRF,
			headers: map[string]string{"If-Match": bad},
		})
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("If-Match %q = %d body=%s", bad, rec.Code, rec.Body.String())
		}
		validateProfileContractResponse(t, doc, http.MethodPatch, "/api/v1/profile", rec)
	}
	rec = s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
		body: []byte(`{"display_name":"Precondition OK"}`), contentType: "application/json",
		cookies: ownerCookies, csrfHeader: ownerCSRF,
		headers: map[string]string{"If-Match": etag1},
	})
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") == "" || rec.Header().Get("ETag") == etag1 {
		t.Fatalf("matched If-Match = %d ETag=%q", rec.Code, rec.Header().Get("ETag"))
	}
	validateProfileContractResponse(t, doc, http.MethodPatch, "/api/v1/profile", rec)

	// 跨用户防护：other 的会话写自己的资料，不改变 owner；尝试提交 user_id 等未知字段 422。
	otherCookies, otherCSRF := sessionAuthCookies(otherSession)
	rec = s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
		body: []byte(`{"display_name":"Other Updated"}`), contentType: "application/json",
		cookies: otherCookies, csrfHeader: otherCSRF,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("other patch = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
		body: []byte(`{"user_id":"` + ownerID + `","display_name":"IDOR"}`), contentType: "application/json",
		cookies: otherCookies, csrfHeader: otherCSRF,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("user_id override = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{
		cookies: ownerCookies,
	}); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Precondition OK") {
		t.Fatalf("owner profile affected by other user: %d %s", got.Code, got.Body.String())
	}
	// 审计脱敏：profile.update 仅含 changed_fields，不含邮箱/显示名/口令。
	rawAudit, _ := json.Marshal(s.audit.snapshot())
	for _, leaked := range []string{"new.owner@example.com", "New Owner", "Precondition OK", "correct horse battery staple"} {
		if strings.Contains(string(rawAudit), leaked) {
			t.Fatalf("identity audit leaked %q: %s", leaked, rawAudit)
		}
	}
}

func TestProfilePasswordAPIChangeAndTOTPFailClosed(t *testing.T) {
	s := newSQLiteProfileServer(t)
	user, session1 := s.createUser("admin@example.com", "correct horse battery staple", "Admin")
	login2, appErr := s.svc.Login(s.ctx, "admin@example.com", "correct horse battery staple")
	if appErr != nil || login2.Session == nil {
		t.Fatalf("second login: %+v %v", login2, appErr)
	}
	cookies, csrf := sessionAuthCookies(session1)
	doc := profileContractDoc(t, s)

	// 校验错误：current_password/new_password 字段与契约。
	rec := s.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body: []byte(`{"new_password":"short"}`), contentType: "application/json",
		cookies: cookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("password validation = %d body=%s", rec.Code, rec.Body.String())
	}
	fields := envelopeFields(t, decodeAPIEnvelope(t, rec))
	if len(fields) != 2 || fields[0].Field != "current_password" || fields[1].Field != "new_password" {
		t.Fatalf("password validation fields = %+v", fields)
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/password", rec)

	// 当前口令错误 401 UNAUTHENTICATED（无挑战、会话保持、审计失败事件脱敏）。
	s.audit.reset()
	rec = s.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body:        []byte(`{"current_password":"wrong current password","new_password":"another long passphrase value"}`),
		contentType: "application/json", cookies: cookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("wrong current password = %d headers=%v", rec.Code, rec.Header())
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/password", rec)
	if got := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: session1.Token}},
	}); got.Code != http.StatusOK {
		t.Fatalf("session invalidated by wrong current password: %d", got.Code)
	}
	failEvents := s.audit.snapshot()
	if len(failEvents) != 1 || failEvents[0].Action != identity.AuditActionProfilePasswordFail {
		t.Fatalf("password failure audit = %+v", failEvents)
	}
	rawFail, _ := json.Marshal(failEvents)
	if strings.Contains(string(rawFail), "wrong current password") || strings.Contains(string(rawFail), "another long passphrase value") {
		t.Fatalf("password failure audit leaked password: %s", rawFail)
	}

	// 成功改密 204 空体、清除 Cookie + Clear-Site-Data；旧会话全部失效，不签发新会话。
	s.audit.reset()
	rec = s.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body:        []byte(`{"current_password":"correct horse battery staple","new_password":"another long passphrase value"}`),
		contentType: "application/json", cookies: cookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("change password = %d body=%q", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/password", rec)
	if rec.Header().Get("Clear-Site-Data") != identity.ClearSiteDataValue || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("change password headers = %v", rec.Header())
	}
	cleared := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		cleared[c.Name] = c
	}
	for _, name := range []string{identity.SessionCookieName, identity.CSRFCookieName, identity.PreAuthCookieName} {
		c := cleared[name]
		if c == nil || c.MaxAge >= 0 || c.Value != "" {
			t.Fatalf("change password did not clear %s: %+v", name, rec.Result().Cookies())
		}
	}
	// 不签发新会话：Set-Cookie 仅清除 Cookie，绝不含有效会话令牌值。
	for _, c := range rec.Result().Cookies() {
		if c.Name == identity.SessionCookieName && c.Value != "" {
			t.Fatalf("change password issued session cookie: %+v", c)
		}
	}
	for _, sess := range []identity.Session{session1, *login2.Session} {
		got := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{
			cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: sess.Token}},
		})
		if got.Code != http.StatusUnauthorized {
			t.Fatalf("old session still valid after password change: %d", got.Code)
		}
	}
	if n := s.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID); n != 2 {
		t.Fatalf("session rows after change = %d, want 2 (no new session)", n)
	}
	successEvents := s.audit.snapshot()
	if len(successEvents) != 1 || successEvents[0].Action != identity.AuditActionProfilePassword || successEvents[0].Outcome != "success" {
		t.Fatalf("password success audit = %+v", successEvents)
	}
	rawSuccess, _ := json.Marshal(successEvents)
	for _, leaked := range []string{"correct horse battery staple", "another long passphrase value"} {
		if strings.Contains(string(rawSuccess), leaked) {
			t.Fatalf("password success audit leaked %q: %s", leaked, rawSuccess)
		}
	}
	// 旧口令登录失败，新口令成功（服务层）。
	if _, err := s.svc.Login(s.ctx, "admin@example.com", "correct horse battery staple"); err == nil {
		t.Fatal("old password login succeeded")
	}
	if res, err := s.svc.Login(s.ctx, "admin@example.com", "another long passphrase value"); err != nil || res.Session == nil {
		t.Fatalf("new password login = %+v err=%v", res, err)
	}

	// TOTP：默认未注入校验器 fail-closed 503，不能绕过；注入校验器后可成功（#51 接线点）。
	totpSrv := newSQLiteProfileServer(t)
	totpUser, totpSession := totpSrv.createUser("totp@example.com", "correct horse battery staple", "TOTP")
	if _, err := totpSrv.st.Exec(totpSrv.ctx,
		`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
		 VALUES (?, '{"v":1}', 1, 1, NULL, 1, 1)`, totpUser.ID); err != nil {
		t.Fatalf("insert user_totp: %v", err)
	}
	totpSrv.writeSettings(`{"security":{"otp_enabled":true}}`)
	totpCookies, totpCSRF := sessionAuthCookies(totpSession)
	rec = totpSrv.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body:        []byte(`{"current_password":"correct horse battery staple","new_password":"another long passphrase value","totp_code":"123456"}`),
		contentType: "application/json", cookies: totpCookies, csrfHeader: totpCSRF,
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("TOTP without verifier = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/password", rec)
	if got := totpSrv.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: totpSession.Token}},
	}); got.Code != http.StatusOK {
		t.Fatalf("TOTP unavailable request changed session/password: %d", got.Code)
	}

	// 注入 #51 可实现的 TOTPVerifier：缺失/非法 422、错误 401、正确 204。
	verifier := &apiTOTPVerifier{ok: true}
	totpSrv2 := newSQLiteProfileServer(t, identity.WithTOTPVerifier(verifier))
	totpUser2, totpSession2 := totpSrv2.createUser("totp2@example.com", "correct horse battery staple", "TOTP2")
	if _, err := totpSrv2.st.Exec(totpSrv2.ctx,
		`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
		 VALUES (?, '{"v":1}', 1, 1, NULL, 1, 1)`, totpUser2.ID); err != nil {
		t.Fatalf("insert user_totp: %v", err)
	}
	totpSrv2.writeSettings(`{"security":{"otp_enabled":true}}`)
	c2, csrf2 := sessionAuthCookies(totpSession2)
	rec = totpSrv2.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body:        []byte(`{"current_password":"correct horse battery staple","new_password":"another long passphrase value"}`),
		contentType: "application/json", cookies: c2, csrfHeader: csrf2,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("TOTP missing code = %d body=%s", rec.Code, rec.Body.String())
	}
	verifier.ok = false
	rec = totpSrv2.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body:        []byte(`{"current_password":"correct horse battery staple","new_password":"another long passphrase value","totp_code":"123456"}`),
		contentType: "application/json", cookies: c2, csrfHeader: csrf2,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP invalid code = %d body=%s", rec.Code, rec.Body.String())
	}
	verifier.ok = true
	rec = totpSrv2.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body:        []byte(`{"current_password":"correct horse battery staple","new_password":"another long passphrase value","totp_code":"123456"}`),
		contentType: "application/json", cookies: c2, csrfHeader: csrf2,
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("TOTP valid code = %d body=%s", rec.Code, rec.Body.String())
	}
	if verifier.lastUserID != totpUser2.ID || verifier.lastCode != "123456" {
		t.Fatalf("TOTP verifier args = %q / %q", verifier.lastUserID, verifier.lastCode)
	}
}

type apiTOTPVerifier struct {
	ok         bool
	lastUserID string
	lastCode   string
}

func (v *apiTOTPVerifier) VerifyTOTP(_ context.Context, userID, code string) (bool, error) {
	v.lastUserID = userID
	v.lastCode = code
	return v.ok, nil
}

func TestProfileAvatarAPIFlowBoundariesAndReadContract(t *testing.T) {
	s := newSQLiteProfileServer(t)
	owner, ownerSession := s.createUser("owner@example.com", "correct horse battery staple", "Owner")
	_, viewerSession := s.createUser("viewer@example.com", "correct horse battery staple", "Viewer")
	ownerCookies, ownerCSRF := sessionAuthCookies(ownerSession)
	doc := profileContractDoc(t, s)

	// 上传边界：Content-Type 不支持 415；未知查询 422。
	rec := s.do(http.MethodPost, "/api/v1/profile/avatar", profileRequestOptions{
		body: makeProfilePNG(t, 8, 8), contentType: "text/plain", cookies: ownerCookies, csrfHeader: ownerCSRF,
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("avatar bad content type = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/avatar", rec)
	rec = s.do(http.MethodPost, "/api/v1/profile/avatar?foo=1", profileRequestOptions{
		body: makeProfilePNG(t, 8, 8), contentType: "image/png", cookies: ownerCookies, csrfHeader: ownerCSRF,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("avatar unknown query = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/avatar", rec)

	// 以 image/png 请求头提交 GIF/SVG/WebP/APNG/超尺寸均 422（不信任 Content-Type 魔数校验）；
	// 超过 1 MiB -> 413。
	apng := profilePNGWithChunk(t, makeProfilePNG(t, 8, 8), "acTL", []byte{0, 0, 0, 1, 0, 0, 0, 0})
	invalidUploads := []struct {
		name string
		body []byte
		ct   string
		code int
		want core.FieldErrorCode
	}{
		{"gif", []byte("GIF89a\x01\x00\x01\x00"), "image/png", 422, core.FieldUnsupportedValue},
		{"webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), "image/jpeg", 422, core.FieldUnsupportedValue},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), "image/png", 422, core.FieldUnsupportedValue},
		{"apng", apng, "image/png", 422, core.FieldUnsupportedValue},
		{"overside", makeProfilePNG(t, 1025, 1), "image/png", 422, core.FieldOutOfRange},
		{"truncated", makeProfilePNG(t, 8, 8)[:16], "image/png", 422, core.FieldInvalidFormat},
		{"oversized", bytes.Repeat([]byte("A"), int(identity.MaxAvatarUploadBytes)+1), "image/png", 413, ""},
	}
	for _, tc := range invalidUploads {
		rec = s.do(http.MethodPost, "/api/v1/profile/avatar", profileRequestOptions{
			body: tc.body, contentType: tc.ct, cookies: ownerCookies, csrfHeader: ownerCSRF,
		})
		if rec.Code != tc.code {
			t.Fatalf("avatar %s = %d want %d body=%s", tc.name, rec.Code, tc.code, rec.Body.String())
		}
		env := decodeAPIEnvelope(t, rec)
		if tc.code == 422 {
			if env.Code != core.CodeValidationError {
				t.Fatalf("avatar %s code = %s", tc.name, env.Code)
			}
			fields := envelopeFields(t, env)
			if len(fields) != 1 || fields[0].Field != "avatar" || fields[0].Code != tc.want {
				t.Fatalf("avatar %s fields = %+v", tc.name, fields)
			}
		} else if env.Code != core.CodePayloadTooLarge {
			t.Fatalf("avatar %s code = %s", tc.name, env.Code)
		}
		validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/avatar", rec)
	}
	if got := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{cookies: ownerCookies}); strings.Contains(got.Body.String(), `"avatar_key":"`) {
		t.Fatalf("invalid upload changed profile: %s", got.Body.String())
	}

	// 有效 PNG 上传：200 AuthUser + ETag；契约校验；
	// 但先给 PNG 加 tEXt 元数据验证剥离。
	marker := []byte("containix-api-secret-meta")
	pngWithMeta := profilePNGWithChunk(t, makeProfilePNG(t, 32, 24), "tEXt", append([]byte("Comment\x00"), marker...))
	s.audit.reset()
	rec = s.do(http.MethodPost, "/api/v1/profile/avatar", profileRequestOptions{
		body: pngWithMeta, contentType: "image/png", cookies: ownerCookies, csrfHeader: ownerCSRF,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("avatar upload = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/avatar", rec)
	if rec.Header().Get("ETag") == "" {
		t.Fatal("avatar upload missing ETag")
	}
	var uploaded identity.User
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &uploaded); err != nil {
		t.Fatalf("decode avatar upload user: %v", err)
	}
	if uploaded.ID != owner.ID || uploaded.AvatarKey == nil || uploaded.AvatarURL == nil ||
		!strings.HasPrefix(*uploaded.AvatarKey, "avatars/") || !strings.HasPrefix(*uploaded.AvatarURL, "/files/avatars/") {
		t.Fatalf("uploaded user = %+v", uploaded)
	}
	name := strings.TrimPrefix(*uploaded.AvatarURL, "/files/avatars/")
	if *uploaded.AvatarKey != "avatars/"+name {
		t.Fatalf("avatar key/url mismatch: %q vs %q", *uploaded.AvatarKey, *uploaded.AvatarURL)
	}
	if err := storage.ValidateObjectName(storage.KindAvatar, name); err != nil {
		t.Fatalf("returned avatar name invalid: %v", err)
	}
	avatarPath := filepath.Join(s.avatarRoot, "avatars")
	entries, err := os.ReadDir(avatarPath)
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("avatar storage entries = %v err=%v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(avatarPath, name)); err != nil {
		t.Fatalf("stored avatar missing: %v", err)
	}
	disk, err := os.ReadFile(filepath.Join(avatarPath, name))
	if err != nil || bytes.Contains(disk, marker) || bytes.Contains(disk, []byte("tEXt")) {
		t.Fatalf("stored avatar not re-encoded / metadata leak: err=%v bytes=%d", err, len(disk))
	}
	rawAudit, _ := json.Marshal(s.audit.snapshot())
	for _, leaked := range []string{name, *uploaded.AvatarKey, string(marker), "tEXt"} {
		if strings.Contains(string(rawAudit), leaked) {
			t.Fatalf("avatar upload audit leaked %q: %s", leaked, rawAudit)
		}
	}
	// auth/me 带出头像字段。
	recMe := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{cookies: ownerCookies})
	if recMe.Code != http.StatusOK || !strings.Contains(recMe.Body.String(), `"avatar_url":"/files/avatars/`+name+`"`) {
		t.Fatalf("auth/me missing avatar: %d %s", recMe.Code, recMe.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodGet, "/api/v1/auth/me", recMe)

	// 受控读取：已认证会话（owner 与 viewer 均可读）返回服务端类型/强 ETag/私有缓存头与安全头。
	for _, cookies := range [][]*http.Cookie{
		{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
		{{Name: identity.SessionCookieName, Value: viewerSession.Token}},
	} {
		readRec := s.do(http.MethodGet, "/files/avatars/"+name, profileRequestOptions{cookies: cookies})
		if readRec.Code != http.StatusOK {
			t.Fatalf("avatar read = %d body=%s", readRec.Code, readRec.Body.String())
		}
		if readRec.Header().Get("Content-Type") != "image/png" ||
			readRec.Header().Get("Cache-Control") != "private, max-age=3600" ||
			readRec.Header().Get("ETag") == "" || readRec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			readRec.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML ||
			readRec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("avatar read headers = %v", readRec.Header())
		}
		if !bytes.Equal(readRec.Body.Bytes(), disk) {
			t.Fatal("avatar read bytes differ from stored normalized object")
		}
		if readRec.Header().Get("ETag") != `"`+sha256Hex(disk)+`"` {
			t.Fatalf("avatar ETag = %q", readRec.Header().Get("ETag"))
		}
	}
	etag := `"` + sha256Hex(disk) + `"`
	readRec := s.do(http.MethodGet, "/files/avatars/"+name, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
		headers: map[string]string{"If-None-Match": etag},
	})
	if readRec.Code != http.StatusNotModified || readRec.Body.Len() != 0 || readRec.Header().Get("ETag") != etag {
		t.Fatalf("avatar 304 = %d body=%q ETag=%q", readRec.Code, readRec.Body.String(), readRec.Header().Get("ETag"))
	}
	// RFC 9110 §13.1.2 弱比较：If-None-Match: W/"..." 与强 ETag 等价返回 304。
	weakRead := s.do(http.MethodGet, "/files/avatars/"+name, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
		headers: map[string]string{"If-None-Match": `W/` + etag},
	})
	if weakRead.Code != http.StatusNotModified || weakRead.Body.Len() != 0 ||
		weakRead.Header().Get("ETag") != etag ||
		weakRead.Header().Get("Cache-Control") != "private, max-age=3600" ||
		weakRead.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML {
		t.Fatalf("avatar weak 304 = %d body=%q headers=%v", weakRead.Code, weakRead.Body.String(), weakRead.Header())
	}
	weakMismatch := s.do(http.MethodGet, "/files/avatars/"+name, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
		headers: map[string]string{"If-None-Match": `W/"deadbeef"`},
	})
	if weakMismatch.Code != http.StatusOK || weakMismatch.Body.Len() != len(disk) {
		t.Fatalf("avatar weak mismatch = %d len=%d", weakMismatch.Code, weakMismatch.Body.Len())
	}
	headRec := s.do(http.MethodHead, "/files/avatars/"+name, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	})
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 || headRec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("avatar HEAD = %d body=%q ct=%q", headRec.Code, headRec.Body.String(), headRec.Header().Get("Content-Type"))
	}
	// 未认证 401；未知查询参数 422 unknown_parameter；非法名称/未引用名称 404，
	// 错误均使用 API 错误外壳 + 非 HTML CSP（CSPNonHTML）且不泄露存储路径。
	unauthRead := s.do(http.MethodGet, "/files/avatars/"+name, profileRequestOptions{})
	unauthEnv := assertFileJSONError(t, unauthRead, http.StatusUnauthorized, core.CodeUnauthenticated)
	if strings.Contains(unauthRead.Body.String(), s.avatarRoot) || strings.Contains(string(unauthEnv.Data), name) {
		t.Fatalf("unauthenticated file error leaked path: %s", unauthRead.Body.String())
	}
	unknownQuery := s.do(http.MethodGet, "/files/avatars/"+name+"?foo=1&bar=2", profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	})
	unknownEnv := assertFileJSONError(t, unknownQuery, http.StatusUnprocessableEntity, core.CodeValidationError)
	unknownFields := envelopeFields(t, unknownEnv)
	if len(unknownFields) != 2 ||
		unknownFields[0].Field != "bar" || unknownFields[0].Code != core.FieldUnknownParameter ||
		unknownFields[1].Field != "foo" || unknownFields[1].Code != core.FieldUnknownParameter {
		t.Fatalf("file route unknown query fields = %+v", unknownFields)
	}
	if strings.Contains(unknownQuery.Body.String(), s.avatarRoot) {
		t.Fatalf("unknown-query error leaked storage path: %s", unknownQuery.Body.String())
	}
	for _, badName := range []string{
		"..%2Fsecret.png", "not-a-uuid.png", strings.ToUpper(name),
		"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99.png", strings.TrimSuffix(name, ".png") + ".gif",
	} {
		badRec := s.do(http.MethodGet, "/files/avatars/"+badName, profileRequestOptions{
			cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
		})
		badEnv := assertFileJSONError(t, badRec, http.StatusNotFound, core.CodeNotFound)
		if badEnv.Message != "Not found." || len(badEnv.Data) != 0 {
			t.Fatalf("avatar bad name %q envelope = %+v", badName, badEnv)
		}
		if strings.Contains(badRec.Body.String(), s.avatarRoot) || strings.Contains(badRec.Body.String(), "avatars/") ||
			strings.Contains(badRec.Body.String(), badName) {
			t.Fatalf("avatar error leaked path for %q: %s", badName, badRec.Body.String())
		}
	}
	unreferenced := s.do(http.MethodGet, "/files/avatars/not-a-uuid.png", profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	})
	assertFileJSONError(t, unreferenced, http.StatusNotFound, core.CodeNotFound)

	// 跨用户防护：viewer 的 DELETE/PATCH 不会影响 owner 头像；viewer 未设置头像 DELETE 404。
	viewerCookies, viewerCSRF := sessionAuthCookies(viewerSession)
	rec = s.do(http.MethodDelete, "/api/v1/profile/avatar", profileRequestOptions{cookies: viewerCookies, csrfHeader: viewerCSRF})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("viewer delete without avatar = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodDelete, "/api/v1/profile/avatar", rec)
	rec = s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
		body: []byte(`{"avatar_key":"` + *uploaded.AvatarKey + `"}`), contentType: "application/json",
		cookies: viewerCookies, csrfHeader: viewerCSRF,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("viewer direct avatar_key patch = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := s.do(http.MethodGet, "/files/avatars/"+name, profileRequestOptions{cookies: viewerCookies}); got.Code != http.StatusOK {
		t.Fatalf("owner avatar disappeared after viewer attempts: %d", got.Code)
	}

	// 替换为 JPEG：旧对象被删除、旧名称 404、新名称可读且为 image/jpeg。
	rec = s.do(http.MethodPost, "/api/v1/profile/avatar", profileRequestOptions{
		body: makeProfileJPEG(t, 24, 20), contentType: "application/jpeg",
		cookies: ownerCookies, csrfHeader: ownerCSRF,
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		// image/jpeg 才是支持的媒体类型；application/jpeg 应 415。
		t.Fatalf("application/jpeg = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodPost, "/api/v1/profile/avatar", profileRequestOptions{
		body: makeProfileJPEG(t, 24, 20), contentType: "image/jpeg", cookies: ownerCookies, csrfHeader: ownerCSRF,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("jpeg upload = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodPost, "/api/v1/profile/avatar", rec)
	var jpegUser identity.User
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &jpegUser); err != nil || jpegUser.AvatarKey == nil {
		t.Fatalf("jpeg user = %+v err=%v", jpegUser, err)
	}
	newName := strings.TrimPrefix(*jpegUser.AvatarURL, "/files/avatars/")
	if newName == name || !strings.HasSuffix(newName, ".jpg") {
		t.Fatalf("replacement name = %q (old %q)", newName, name)
	}
	entries, _ = os.ReadDir(avatarPath)
	if len(entries) != 1 || entries[0].Name() != newName {
		t.Fatalf("after replace storage entries = %v", entries)
	}
	if oldRead := s.do(http.MethodGet, "/files/avatars/"+name, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	}); oldRead.Code != http.StatusNotFound {
		t.Fatalf("old avatar still served: %d", oldRead.Code)
	}
	newRead := s.do(http.MethodGet, "/files/avatars/"+newName, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	})
	if newRead.Code != http.StatusOK || newRead.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("new avatar read = %d ct=%q", newRead.Code, newRead.Header().Get("Content-Type"))
	}

	// 删除：If-Match 不匹配 412；匹配 204 空体 + 新 ETag；存储清空、读 404、重复删除 404。
	for _, bad := range []string{`"wrong"`, `*`, `W/"weak"`, `"a","b"`} {
		rec = s.do(http.MethodDelete, "/api/v1/profile/avatar", profileRequestOptions{
			cookies: ownerCookies, csrfHeader: ownerCSRF, headers: map[string]string{"If-Match": bad},
		})
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("delete avatar If-Match %q = %d body=%s", bad, rec.Code, rec.Body.String())
		}
		validateProfileContractResponse(t, doc, http.MethodDelete, "/api/v1/profile/avatar", rec)
	}
	meRec := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{cookies: ownerCookies})
	meETag := meRec.Header().Get("ETag")
	if meETag == "" {
		t.Fatal("auth/me ETag missing before delete")
	}
	s.audit.reset()
	rec = s.do(http.MethodDelete, "/api/v1/profile/avatar", profileRequestOptions{
		cookies: ownerCookies, csrfHeader: ownerCSRF, headers: map[string]string{"If-Match": meETag},
	})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || rec.Header().Get("ETag") == "" {
		t.Fatalf("delete avatar = %d body=%q ETag=%q", rec.Code, rec.Body.String(), rec.Header().Get("ETag"))
	}
	validateProfileContractResponse(t, doc, http.MethodDelete, "/api/v1/profile/avatar", rec)
	entries, _ = os.ReadDir(avatarPath)
	if len(entries) != 0 {
		t.Fatalf("avatar storage not cleaned: %v", entries)
	}
	if got := s.do(http.MethodGet, "/files/avatars/"+newName, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	}); got.Code != http.StatusNotFound {
		t.Fatalf("deleted avatar still readable: %d", got.Code)
	}
	deletedRead := s.do(http.MethodGet, "/files/avatars/"+newName, profileRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: ownerSession.Token}},
	})
	assertFileJSONError(t, deletedRead, http.StatusNotFound, core.CodeNotFound)
	rec = s.do(http.MethodDelete, "/api/v1/profile/avatar", profileRequestOptions{cookies: ownerCookies, csrfHeader: ownerCSRF})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second delete avatar = %d body=%s", rec.Code, rec.Body.String())
	}
	validateProfileContractResponse(t, doc, http.MethodDelete, "/api/v1/profile/avatar", rec)
	delEvents := s.audit.snapshot()
	if len(delEvents) != 1 || delEvents[0].Action != identity.AuditActionProfileAvatarDeleted {
		t.Fatalf("delete avatar audit = %+v", delEvents)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestProfileAPIWorksOnPostgresWhenConfigured(t *testing.T) {
	if !testdb.PostgresConfigured() {
		t.Skipf("%s not set; dual-dialect API smoke skipped", testdb.PostgresDSNEnv)
	}
	db := testdb.Postgres(t)
	s := newProfileTestServer(t, db.Open(t))
	user, session := s.createUser("pg@example.com", "correct horse battery staple", "PG")
	cookies, csrf := sessionAuthCookies(session)
	rec := s.do(http.MethodPatch, "/api/v1/profile", profileRequestOptions{
		body: []byte(`{"display_name":"PG Updated"}`), contentType: "application/json",
		cookies: cookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PG patch = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodPost, "/api/v1/profile/avatar", profileRequestOptions{
		body: makeProfilePNG(t, 12, 12), contentType: "image/png", cookies: cookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PG avatar upload = %d body=%s", rec.Code, rec.Body.String())
	}
	var uploaded identity.User
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &uploaded); err != nil || uploaded.AvatarKey == nil {
		t.Fatalf("PG uploaded user = %+v err=%v", uploaded, err)
	}
	rec = s.do(http.MethodDelete, "/api/v1/profile/avatar", profileRequestOptions{cookies: cookies, csrfHeader: csrf})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PG avatar delete = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodPost, "/api/v1/profile/password", profileRequestOptions{
		body:        []byte(`{"current_password":"correct horse battery staple","new_password":"another long passphrase value"}`),
		contentType: "application/json", cookies: cookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PG change password = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := s.do(http.MethodGet, "/api/v1/auth/me", profileRequestOptions{cookies: cookies}); got.Code != http.StatusUnauthorized {
		t.Fatalf("PG old session after password change = %d", got.Code)
	}
	_ = user
}
