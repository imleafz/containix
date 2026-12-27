package csrf

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
)

func TestEnsureAnonymousTokenAndReuse(t *testing.T) {
	rec := httptest.NewRecorder()
	token := Ensure(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if len(token) != 43 || !identity.ValidCSRFTokenFormat(token) {
		t.Fatalf("invalid token: %q", token)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != CookieName || !cookies[0].Secure || cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatalf("bad cookie attributes: %+v", cookies)
	}
	rec2 := httptest.NewRecorder()
	get2 := httptest.NewRequest(http.MethodGet, "/", nil)
	get2.AddCookie(cookies[0])
	if got := Ensure(rec2, get2); got != token || len(rec2.Result().Cookies()) != 0 {
		t.Fatalf("Ensure unexpectedly rotated anonymous token: %q cookies=%v", got, rec2.Result().Cookies())
	}
	// 畸形 Cookie 视为缺失并重新生成。
	rec3 := httptest.NewRecorder()
	get3 := httptest.NewRequest(http.MethodGet, "/", nil)
	get3.AddCookie(&http.Cookie{Name: CookieName, Value: "invalid"})
	if got := Ensure(rec3, get3); !identity.ValidCSRFTokenFormat(got) || got == "invalid" || len(rec3.Result().Cookies()) != 1 {
		t.Fatalf("invalid cookie not rotated: %q cookies=%v", got, rec3.Result().Cookies())
	}
}

type sessionAuthStub struct{}

func (sessionAuthStub) Authenticate(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	if mode == httpx.AuthMethodSession {
		if c, err := r.Cookie(identity.SessionCookieName); err == nil && httpx.IsValidSessionToken(c.Value) {
			return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		}
	}
	return httpx.Principal{}, httpx.ErrUnauthenticated
}

func TestEnsureSessionDerivedToken(t *testing.T) {
	meta := httpx.RouteMeta{
		ID: "page.csrf_test", Method: http.MethodGet, Path: "/csrf-test",
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	var token string
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{Authenticator: sessionAuthStub{}}})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token = Ensure(w, r)
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	sessionToken := "cnxs_" + strings.Repeat("A", 43)
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/csrf-test", nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: sessionToken})
	rec := httptest.NewRecorder()
	reg.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	want := identity.SessionCSRFToken(sessionToken)
	if token != want {
		t.Fatalf("session derived token = %q, want %q", token, want)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != CookieName || cookies[0].Value != want {
		t.Fatalf("session csrf cookie = %+v", cookies)
	}
}
