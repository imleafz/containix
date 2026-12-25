package csrf

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/httpx"
)

func TestEnsureAndValidateScopedRoutes(t *testing.T) {
	rec := httptest.NewRecorder()
	token := Ensure(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if len(token) != 43 || !validFormat(token) {
		t.Fatalf("invalid token: %q", token)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != CookieName || !cookies[0].Secure || cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("bad cookie attributes: %+v", cookies)
	}
	rec2 := httptest.NewRecorder()
	get2 := httptest.NewRequest(http.MethodGet, "/", nil)
	get2.AddCookie(cookies[0])
	if got := Ensure(rec2, get2); got != token || len(rec2.Result().Cookies()) != 0 {
		t.Fatalf("Ensure rotated token unexpectedly: %q cookies=%v", got, rec2.Result().Cookies())
	}

	meta := httpx.RouteMeta{
		ID: "page.demo.form.post", Method: http.MethodPost, Path: "/demo/form",
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
		CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Services: httpx.GateServices{CSRFValidator: Validator{}, Authenticator: publicAuth{}},
	})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	post := func(token string) *httptest.ResponseRecorder {
		form := url.Values{FieldName: {token}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/demo/form", io.NopCloser(strings.NewReader(form)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookies[0])
		rec := httptest.NewRecorder()
		reg.ServeHTTP(rec, req)
		return rec
	}
	if got := post(token).Code; got != http.StatusNoContent {
		t.Fatalf("valid CSRF = %d, want 204", got)
	}
	if got := post("invalid-token").Code; got != http.StatusForbidden {
		t.Fatalf("invalid CSRF = %d, want 403", got)
	}
	// 缺失 cookie 与缺失表单字段均失败。
	req := httptest.NewRequest(http.MethodPost, "/demo/form", strings.NewReader(url.Values{FieldName: {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	reg.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing cookie = %d, want 403", rec.Code)
	}
}

type publicAuth struct{}

func (publicAuth) Authenticate(context.Context, *http.Request, httpx.RouteMeta, httpx.AuthMethod) (httpx.Principal, error) {
	return httpx.Principal{}, nil
}
