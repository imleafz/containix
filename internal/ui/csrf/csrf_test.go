package csrf

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
)

func sequenceResolver(t *testing.T, fills ...byte) *identity.CSRFResolver {
	t.Helper()
	i := 0
	resolver, err := identity.NewCSRFResolver(func(n int) ([]byte, error) {
		if n != 32 {
			t.Fatalf("random source requested %d bytes, want 32", n)
		}
		if i >= len(fills) {
			i = len(fills) - 1
		}
		fill := fills[i]
		i++
		return bytes.Repeat([]byte{fill}, 32), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return resolver
}

func TestEnsureAnonymousTokenAndReuse(t *testing.T) {
	resolver := sequenceResolver(t, 1, 2)
	rec := httptest.NewRecorder()
	token := Ensure(resolver, rec, httptest.NewRequest(http.MethodGet, "/", nil))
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
	if got := Ensure(resolver, rec2, get2); got != token || len(rec2.Result().Cookies()) != 0 {
		t.Fatalf("Ensure unexpectedly rotated anonymous token: %q cookies=%v", got, rec2.Result().Cookies())
	}
	// 畸形 Cookie 视为缺失并重新生成（随机源下一输出）。
	rec3 := httptest.NewRecorder()
	get3 := httptest.NewRequest(http.MethodGet, "/", nil)
	get3.AddCookie(&http.Cookie{Name: CookieName, Value: "invalid"})
	if got := Ensure(resolver, rec3, get3); !identity.ValidCSRFTokenFormat(got) || got == "invalid" ||
		got == token || len(rec3.Result().Cookies()) != 1 {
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
	resolver := sequenceResolver(t, 7)
	var token string
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{Authenticator: sessionAuthStub{}}})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token = Ensure(resolver, w, r)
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

func TestEnsureRandomFailureFailsClosed(t *testing.T) {
	failing, err := identity.NewCSRFResolver(func(int) ([]byte, error) { return nil, errors.New("rng failed") })
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if got := Ensure(failing, rec, httptest.NewRequest(http.MethodGet, "/", nil)); got != "" {
		t.Fatalf("failing random source returned token %q", got)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("failing random source wrote cookies: %v", rec.Result().Cookies())
	}
	short, err := identity.NewCSRFResolver(func(int) ([]byte, error) { return []byte{1, 2, 3}, nil })
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	if got := Ensure(short, rec, httptest.NewRequest(http.MethodGet, "/", nil)); got != "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("short random source = %q cookies=%v", got, rec.Result().Cookies())
	}
	// nil resolver fail-closed。
	rec = httptest.NewRecorder()
	if got := Ensure(nil, rec, httptest.NewRequest(http.MethodGet, "/", nil)); got != "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("nil resolver = %q cookies=%v", got, rec.Result().Cookies())
	}
}
