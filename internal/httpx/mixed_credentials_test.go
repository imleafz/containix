package httpx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/imleafz/containix/internal/core"
)

func TestMixedCredentialsAlwaysReturn401AcrossSurfaces(t *testing.T) {
	logger, _ := newTestLogger(t)
	validSession := "cnxs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	auth := &recordingAuth{fn: func(_ context.Context, r *http.Request, _ RouteMeta, mode AuthMethod) (Principal, error) {
		if mode == AuthMethodSession {
			if c, err := r.Cookie(sessionCookieName); err == nil && c.Value == validSession {
				return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
			}
		}
		return Principal{}, ErrUnauthenticated
	}}
	audit := &auditRecorder{}
	pageMeta := validMeta(MetaSurfacePage)
	pageMeta.ID, pageMeta.Path, pageMeta.Auth = "page.test.mixed", "/mixed-page", MetaAuthSession
	pageMeta.Audit = []string{AuditTokenAuth}
	noneMeta := validMeta(MetaSurfacePage)
	noneMeta.ID, noneMeta.Path, noneMeta.Auth, noneMeta.Audit = "page.test.mixed_none", "/mixed-none", MetaAuthNone, []string{AuditTokenNone}
	fragMeta := validMeta(MetaSurfaceFragment)
	fragMeta.ID, fragMeta.Path, fragMeta.Auth = "fragment.test.mixed", "/mixed-frag", MetaAuthSession
	apiMeta := validMeta(MetaSurfaceAPI)
	apiMeta.ID, apiMeta.OperationID, apiMeta.Path, apiMeta.Auth = "api.test.mixed", "testMixed", "/api/v1/mixed", MetaAuthSessionOrAPIKey
	apiMeta.Audit = []string{AuditTokenAuth}
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: auth, AuditSink: audit}})
	for _, meta := range []RouteMeta{pageMeta, noneMeta, fragMeta, apiMeta} {
		if err := reg.Register(meta, okHandler); err != nil {
			t.Fatalf("register %s: %v", meta.ID, err)
		}
	}
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	sessionCookie := &http.Cookie{Name: sessionCookieName, Value: validSession}

	// 普通未认证整页 GET 仍 303 到登录页。
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example.com/mixed-page", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?return_to=%2Fmixed-page" {
		t.Fatalf("normal unauthenticated page GET = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}

	mixedCases := []struct {
		name    string
		headers map[string]string
		audit   bool
		reason  string
	}{
		{"valid bearer token", map[string]string{"Authorization": "Bearer cnx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, true, "mixed_credentials"},
		{"malformed bearer", map[string]string{"Authorization": "Bearer bad"}, false, ""},
		{"internal token", map[string]string{"X-Containix-Internal-Token": "internal-secret"}, true, "mixed_credentials"},
		{"x-api-key non-empty", map[string]string{"X-API-Key": "legacy-key"}, true, "mixed_credentials"},
		{"x-api-key empty", map[string]string{"X-API-Key": ""}, false, ""},
		{"x-api-key whitespace", map[string]string{"X-API-Key": "  "}, false, ""},
	}
	for _, tc := range mixedCases {
		t.Run(tc.name, func(t *testing.T) {
			audit.events = nil
			req := httptest.NewRequest(http.MethodGet, "http://app.example.com/mixed-page", nil)
			req.AddCookie(sessionCookie)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("mixed page GET = %d body=%s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" || rec.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("mixed page GET headers = %v", rec.Header())
			}
			if tc.audit {
				if len(audit.events) != 1 || audit.events[0].Outcome != "auth_failed" || audit.events[0].Reason != tc.reason {
					t.Fatalf("mixed audit = %+v, want reason %q", audit.events, tc.reason)
				}
			} else if len(audit.events) != 0 {
				t.Fatalf("malformed/empty carrier should not audit: %+v", audit.events)
			}
		})
	}

	// htmx 整页/片段混合凭据同样 401，不返回 303 Location。
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/mixed-page", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set(legacyAPIKeyHeader, "legacy-key")
	req.Header.Set("HX-Request", "true")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" {
		t.Fatalf("mixed htmx page GET = %d headers=%v", rec.Code, rec.Header())
	}
	// 片段 mix 凭据：401 无 Location/挑战。
	req = httptest.NewRequest(http.MethodGet, "http://app.example.com/mixed-frag", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set(legacyAPIKeyHeader, "legacy-key")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("mixed fragment GET = %d headers=%v", rec.Code, rec.Header())
	}
	// auth=none 页面：普通请求 200；混合凭据 401。
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example.com/mixed-none", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("auth=none page normal = %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "http://app.example.com/mixed-none", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set(legacyAPIKeyHeader, "legacy-key")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("auth=none page mixed = %d body=%s", rec.Code, rec.Body.String())
	}

	// API 混合凭据：401 JSON 外壳，审计 mixed_credentials（X-API-Key 不误记 invalid_session）。
	audit.events = nil
	req = httptest.NewRequest(http.MethodGet, "http://app.example.com/api/v1/mixed", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set(legacyAPIKeyHeader, "legacy-key")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" {
		t.Fatalf("mixed API = %d body=%s", rec.Code, rec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != core.CodeUnauthenticated {
		t.Fatalf("mixed API envelope = %s err=%v", rec.Body.String(), err)
	}
	if len(audit.events) != 1 || audit.events[0].Reason != "mixed_credentials" || audit.events[0].Outcome != "auth_failed" {
		t.Fatalf("mixed API audit = %+v", audit.events)
	}
}
