package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/opsbaseline"
)

type cleanupTestAuth struct {
	mu           sync.Mutex
	clears       int
	validSession string
}

var (
	_ Authenticator        = (*cleanupTestAuth)(nil)
	_ SessionCookieCleaner = (*cleanupTestAuth)(nil)
)

func (a *cleanupTestAuth) Authenticate(_ context.Context, r *http.Request, _ RouteMeta, mode AuthMethod) (Principal, error) {
	if mode == AuthMethodSession {
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value == a.validSession {
			return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		}
	}
	return Principal{}, ErrUnauthenticated
}

func (a *cleanupTestAuth) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.clears++
	a.mu.Unlock()
	clearSessionCookiesForTest(w)
}

func (a *cleanupTestAuth) clearCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.clears
}

// clearSessionCookiesForTest 模拟 identity.Service 的 Cookie 清理行为（仅测试使用）。
func clearSessionCookiesForTest(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: "__Host-containix_csrf", Value: "", Path: "/", Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func baseTestMeta(id, method, path string, surface MetaSurface, auth MetaAuth) RouteMeta {
	return RouteMeta{
		ID:          id,
		OperationID: "",
		Method:      method,
		Path:        path,
		Surface:     surface,
		Auth:        auth,
		Module:      "",
		Permission:  "",
		Scope:       MetaScopeSelf,
		CSRF:        MetaCSRFNone,
		Elevation:   MetaElevationNone,
		Audit:       []string{AuditTokenAuth},
		RateLimit:   MetaRateLimitAPIDefault,
		Concurrency: MetaConcurrencyNone,
		Idempotency: MetaIdempotencyNone,
	}
}

func probeMetricsTestMeta(t *testing.T) RouteMeta {
	t.Helper()
	for _, ep := range opsbaseline.OpsEndpoints {
		if ep.ID != "probe.metrics.get" {
			continue
		}
		return RouteMeta{
			ID:          ep.ID,
			OperationID: ep.OperationID,
			Method:      ep.Method,
			Path:        ep.Path,
			Surface:     MetaSurface(ep.Surface),
			Auth:        MetaAuth(ep.Auth),
			Module:      "",
			Permission:  "",
			Scope:       MetaScopeNone,
			CSRF:        MetaCSRFNone,
			Elevation:   MetaElevationNone,
			Audit:       []string{AuditTokenNone},
			RateLimit:   MetaRateLimitExempt,
			Concurrency: MetaConcurrencyNone,
			Idempotency: MetaIdempotencyNone,
		}
	}
	t.Fatal("probe.metrics.get missing from opsbaseline")
	return RouteMeta{}
}

func TestSessionCookieClearedOnlyWhenSessionCookieParticipated(t *testing.T) {
	validToken := "cnxs_" + strings.Repeat("A", 43)
	auth := &cleanupTestAuth{validSession: validToken}
	reg := NewRegistry(RegistryOptions{Services: GateServices{Authenticator: auth}})
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	sessionMeta := baseTestMeta("api.test.session", http.MethodGet, "/api/v1/test/session", MetaSurfaceAPI, MetaAuthSession)
	sessionMeta.OperationID = "testSession"
	sessionOrKeyMeta := baseTestMeta("api.test.session_or_key", http.MethodGet, "/api/v1/test/session_or_key", MetaSurfaceAPI, MetaAuthSessionOrAPIKey)
	sessionOrKeyMeta.OperationID = "testSessionOrKey"
	apiKeyMeta := baseTestMeta("api.test.api_key", http.MethodGet, "/api/v1/test/api_key", MetaSurfaceAPI, MetaAuthAPIKey)
	apiKeyMeta.OperationID = "testAPIKey"
	machineMeta := baseTestMeta("machine.test.machine", http.MethodGet, "/api/v1/agent/test_machine", MetaSurfaceMachine, MetaAuthMachineToken)
	machineMeta.OperationID = "testMachine"
	internalMeta := baseTestMeta("internal.test.internal", http.MethodGet, "/internal/test_internal", MetaSurfaceInternal, MetaAuthInternalToken)
	internalMeta.RateLimit = MetaRateLimitExempt
	nonePageMeta := baseTestMeta("page.test.none", http.MethodGet, "/test-none", MetaSurfacePage, MetaAuthNone)
	nonePageMeta.Scope = MetaScopeNone
	nonePageMeta.Audit = []string{AuditTokenNone}
	nonePageMeta.RateLimit = MetaRateLimitExempt
	publicPageMeta := baseTestMeta("page.test.public", http.MethodGet, "/test-public", MetaSurfacePage, MetaAuthPublic)
	publicPageMeta.Scope = MetaScopeNone
	publicPageMeta.Audit = []string{AuditTokenNone}
	publicPageMeta.RateLimit = MetaRateLimitExempt

	for _, meta := range []RouteMeta{
		sessionMeta, sessionOrKeyMeta, apiKeyMeta, machineMeta, internalMeta,
		nonePageMeta, publicPageMeta, probeMetricsTestMeta(t),
	} {
		if err := reg.Register(meta, okHandler); err != nil {
			t.Fatalf("register %s: %v", meta.ID, err)
		}
	}

	cases := []struct {
		name           string
		path           string
		cookies        []*http.Cookie
		authorization  string
		wantStatus     int
		wantClearCalls int
	}{
		{"session route valid cookie succeeds", "/api/v1/test/session", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "", http.StatusOK, 0},
		{"session route invalid cookie clears", "/api/v1/test/session", []*http.Cookie{{Name: sessionCookieName, Value: "cnxs_bad"}}, "", http.StatusUnauthorized, 1},
		{"session route mixed credentials no clear", "/api/v1/test/session", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "Bearer bad", http.StatusUnauthorized, 0},
		{"session_or_api_key cookie path clears", "/api/v1/test/session_or_key", []*http.Cookie{{Name: sessionCookieName, Value: "cnxs_bad"}}, "", http.StatusUnauthorized, 1},
		{"session_or_api_key mixed no clear", "/api/v1/test/session_or_key", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "Bearer bad", http.StatusUnauthorized, 0},
		{"session_or_api_key bearer path no clear", "/api/v1/test/session_or_key", nil, "Bearer bad", http.StatusUnauthorized, 0},
		{"api_key route with valid session cookie no clear", "/api/v1/test/api_key", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "", http.StatusUnauthorized, 0},
		{"api_key route with invalid bearer no clear", "/api/v1/test/api_key", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "Bearer cnx_bad", http.StatusUnauthorized, 0},
		{"machine route with valid session cookie no clear", "/api/v1/agent/test_machine", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "", http.StatusUnauthorized, 0},
		{"internal route with valid session cookie no clear", "/internal/test_internal", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "", http.StatusUnauthorized, 0},
		{"none page with valid session cookie no clear", "/test-none", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "", http.StatusOK, 0},
		{"ops probe with valid session cookie no clear", "/metrics", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "", http.StatusUnauthorized, 0},
		{"public page with invalid session cookie clears", "/test-public", []*http.Cookie{{Name: sessionCookieName, Value: "cnxs_bad"}}, "", http.StatusOK, 1},
		{"public page with valid session cookie no clear", "/test-public", []*http.Cookie{{Name: sessionCookieName, Value: validToken}}, "", http.StatusOK, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := auth.clearCount()
			req := httptest.NewRequest(http.MethodGet, "http://app.example.com"+tc.path, nil)
			for _, c := range tc.cookies {
				req.AddCookie(c)
			}
			if tc.authorization != "" {
				req.Header.Set("Authorization", tc.authorization)
			}
			rec := httptest.NewRecorder()
			reg.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := auth.clearCount() - before; got != tc.wantClearCalls {
				t.Fatalf("cleaner calls = %d, want %d", got, tc.wantClearCalls)
			}
			hasClearCookie := false
			for _, c := range rec.Result().Cookies() {
				if c.MaxAge < 0 && (c.Name == sessionCookieName || c.Name == "__Host-containix_csrf") {
					hasClearCookie = true
				}
			}
			if hasClearCookie != (tc.wantClearCalls > 0) {
				t.Fatalf("response Set-Cookie clearing=%v, want %v cookies=%v", hasClearCookie, tc.wantClearCalls > 0, rec.Result().Cookies())
			}
		})
	}
}
