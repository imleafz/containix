package identity_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type csrfTestAuth struct{}

func (csrfTestAuth) Authenticate(_ context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	if meta.Auth == httpx.MetaAuthPublic {
		if mode == httpx.AuthMethodSession {
			if c, err := r.Cookie(identity.SessionCookieName); err == nil && httpx.IsValidSessionToken(c.Value) {
				return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
			}
		}
		return httpx.Principal{}, nil
	}
	if mode == httpx.AuthMethodSession {
		if c, err := r.Cookie(identity.SessionCookieName); err == nil && httpx.IsValidSessionToken(c.Value) {
			return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		}
	}
	return httpx.Principal{}, httpx.ErrUnauthenticated
}

func csrfTestMeta(id, path string, auth httpx.MetaAuth) httpx.RouteMeta {
	op := strings.NewReplacer(".", "", "_", "").Replace(id) + "Op"
	return httpx.RouteMeta{
		ID: id, OperationID: op,
		Method: http.MethodPost, Path: path, Surface: httpx.MetaSurfaceAPI,
		Auth: auth, Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFRequired,
		Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

func TestCSRFValidatorSessionDerivedAndPreAuthDoubleSubmit(t *testing.T) {
	sessionToken := "cnxs_" + strings.Repeat("A", 43)
	derived := identity.SessionCSRFToken(sessionToken)
	preToken := identity.SessionCSRFToken("preauth-random-seed")
	other := identity.SessionCSRFToken("other")

	var handlerCalled int
	var seenName string
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled++
		seenName = r.PostFormValue("display_name")
		w.WriteHeader(http.StatusNoContent)
	})

	sessionMeta := csrfTestMeta("api.test.csrf_session", "/api/v1/test/csrf-session", httpx.MetaAuthSession)
	sessionMeta.OperationID = "testCSRFSession"
	publicMeta := csrfTestMeta("api.test.csrf_public", "/api/v1/test/csrf-public", httpx.MetaAuthPublic)
	publicMeta.OperationID = "testCSRFPublic"

	reg := httpx.NewRegistry(httpx.RegistryOptions{
		PublicOrigin: "https://app.example.com",
		Services: httpx.GateServices{
			Authenticator: csrfTestAuth{},
			CSRFValidator: identity.CSRFValidator{},
		},
	})
	if err := reg.Register(sessionMeta, okHandler); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(publicMeta, okHandler); err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(reg)

	type reqOpts struct {
		path       string
		cookies    []*http.Cookie
		header     []string
		form       url.Values
		formRaw    string
		contentTyp string
		origin     string
	}
	do := func(o reqOpts) *httptest.ResponseRecorder {
		t.Helper()
		body := ""
		ct := o.contentTyp
		if o.form != nil {
			body = o.form.Encode()
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
		} else if o.formRaw != "" {
			body = o.formRaw
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
		}
		req := httptest.NewRequest(http.MethodPost, "https://app.example.com"+o.path, strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		origin := o.origin
		if origin == "" {
			origin = "https://app.example.com"
		}
		req.Header.Set("Origin", origin)
		for _, c := range o.cookies {
			req.AddCookie(c)
		}
		for _, v := range o.header {
			req.Header.Add(identity.CSRFHeaderName, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	sessionCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: sessionToken},
		{Name: identity.CSRFCookieName, Value: derived},
	}
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: preToken}}

	cases := []struct {
		name string
		o    reqOpts
		want int
	}{
		{"session header valid", reqOpts{path: sessionMeta.Path, cookies: sessionCookies, header: []string{derived}}, http.StatusNoContent},
		{"session form valid", reqOpts{path: sessionMeta.Path, cookies: sessionCookies, form: url.Values{"_csrf": {derived}, "display_name": {"keep-me"}}}, http.StatusNoContent},
		{"session wrong header rejected", reqOpts{path: sessionMeta.Path, cookies: sessionCookies, header: []string{preToken}}, http.StatusForbidden},
		{"session other derived rejected", reqOpts{path: sessionMeta.Path, cookies: sessionCookies, header: []string{other}}, http.StatusForbidden},
		{"session wrong cookie rejected", reqOpts{path: sessionMeta.Path, cookies: []*http.Cookie{
			{Name: identity.SessionCookieName, Value: sessionToken},
			{Name: identity.CSRFCookieName, Value: other},
		}, header: []string{derived}}, http.StatusForbidden},
		{"session missing cookie rejected", reqOpts{path: sessionMeta.Path, cookies: []*http.Cookie{
			{Name: identity.SessionCookieName, Value: sessionToken},
		}, header: []string{derived}}, http.StatusForbidden},
		{"session missing token rejected", reqOpts{path: sessionMeta.Path, cookies: sessionCookies}, http.StatusForbidden},
		{"session duplicate header rejected", reqOpts{path: sessionMeta.Path, cookies: sessionCookies, header: []string{derived, derived}}, http.StatusForbidden},
		{"session duplicate form field rejected", reqOpts{path: sessionMeta.Path, cookies: sessionCookies, formRaw: "_csrf=" + derived + "&_csrf=" + derived}, http.StatusForbidden},
		{"session query token not accepted", reqOpts{path: sessionMeta.Path + "?_csrf=" + derived, cookies: sessionCookies}, http.StatusForbidden},
		{"session whitespace token rejected", reqOpts{path: sessionMeta.Path, cookies: sessionCookies, header: []string{" " + derived}}, http.StatusForbidden},
		{"session invalid cookie format rejected", reqOpts{path: sessionMeta.Path, cookies: []*http.Cookie{
			{Name: identity.SessionCookieName, Value: sessionToken},
			{Name: identity.CSRFCookieName, Value: "invalid"},
		}, header: []string{derived}}, http.StatusForbidden},
		{"session duplicate cookie rejected", reqOpts{path: sessionMeta.Path, cookies: []*http.Cookie{
			{Name: identity.SessionCookieName, Value: sessionToken},
			{Name: identity.CSRFCookieName, Value: derived},
			{Name: identity.CSRFCookieName, Value: derived},
		}, header: []string{derived}}, http.StatusForbidden},
		{"public header valid", reqOpts{path: publicMeta.Path, cookies: preCookies, header: []string{preToken}}, http.StatusNoContent},
		{"public form valid", reqOpts{path: publicMeta.Path, cookies: preCookies, form: url.Values{"_csrf": {preToken}, "display_name": {"public-form"}}}, http.StatusNoContent},
		{"public mismatch rejected", reqOpts{path: publicMeta.Path, cookies: preCookies, header: []string{other}}, http.StatusForbidden},
		{"public missing cookie rejected", reqOpts{path: publicMeta.Path, header: []string{preToken}}, http.StatusForbidden},
		{"public missing token rejected", reqOpts{path: publicMeta.Path, cookies: preCookies}, http.StatusForbidden},
		{"public malformed token rejected", reqOpts{path: publicMeta.Path, cookies: []*http.Cookie{{Name: identity.CSRFCookieName, Value: strings.Repeat("a", 43)}}, header: []string{strings.Repeat("a", 43)}}, http.StatusForbidden},
		{"public duplicate form rejected", reqOpts{path: publicMeta.Path, cookies: preCookies, formRaw: "_csrf=" + preToken + "&_csrf=" + preToken}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handlerCalled = 0
			seenName = ""
			rec := do(tc.o)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusNoContent {
				if handlerCalled != 1 {
					t.Fatalf("handler calls = %d, want 1", handlerCalled)
				}
				if tc.name == "session form valid" && seenName != "keep-me" {
					t.Fatalf("handler lost form value after CSRF validation: %q", seenName)
				}
				if tc.name == "public form valid" && seenName != "public-form" {
					t.Fatalf("handler lost form value after CSRF validation: %q", seenName)
				}
			} else if handlerCalled != 0 {
				t.Fatal("handler executed despite CSRF failure")
			}
		})
	}
	// 跨源请求即使 token 正确也必须拒绝（Origin 先于 token 校验）。
	handlerCalled = 0
	rec := do(reqOpts{path: sessionMeta.Path, cookies: sessionCookies, header: []string{derived}, origin: "https://evil.example"})
	if rec.Code != http.StatusForbidden || handlerCalled != 0 {
		t.Fatalf("cross-origin with valid token = %d handler=%d", rec.Code, handlerCalled)
	}
}

func TestCSRFValidatorConcurrent(t *testing.T) {
	meta := csrfTestMeta("api.test.csrf_parallel", "/api/v1/test/csrf-parallel", httpx.MetaAuthPublic)
	meta.OperationID = "testCSRFParallel"
	var okCount atomic.Int64
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		PublicOrigin: "https://app.example.com",
		Services: httpx.GateServices{
			Authenticator: csrfTestAuth{},
			CSRFValidator: identity.CSRFValidator{},
		},
	})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		okCount.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(reg)
	token := identity.SessionCSRFToken("concurrent-seed")
	validCount := 0
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sent := token
			want := http.StatusNoContent
			if i%2 == 1 {
				sent = identity.SessionCSRFToken("other-seed")
				want = http.StatusForbidden
			}
			req := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/test/csrf-parallel", nil)
			req.Header.Set("Origin", "https://app.example.com")
			req.Header.Set(identity.CSRFHeaderName, sent)
			req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: token})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("request %d status = %d, want %d", i, rec.Code, want)
			}
		}(i)
		if i%2 == 0 {
			validCount++
		}
	}
	wg.Wait()
	if got := okCount.Load(); got != int64(validCount) {
		t.Fatalf("handler calls = %d, want %d", got, validCount)
	}
}

func TestCSRFTokenGenerationInjectedRandomAndFailure(t *testing.T) {
	var calls int
	resolver, err := identity.NewCSRFResolver(func(n int) ([]byte, error) {
		if n != 32 {
			t.Fatalf("random source requested %d bytes, want 32", n)
		}
		calls++
		return bytes.Repeat([]byte{byte(calls)}, 32), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := 1; i <= 4; i++ {
		tok, err := resolver.PreAuthCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		want := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 32))
		if tok != want || !identity.ValidCSRFTokenFormat(tok) || len(tok) != 43 {
			t.Fatalf("preauth token %d = %q, want %q", i, tok, want)
		}
		if seen[tok] {
			t.Fatalf("duplicate token generated: %q", tok)
		}
		seen[tok] = true
	}
	// 随机源错误/长度异常 fail-closed：返回空串/错误且不写 Cookie。
	for name, random := range map[string]func(int) ([]byte, error){
		"error": func(int) ([]byte, error) { return nil, errors.New("rng unavailable") },
		"short": func(int) ([]byte, error) { return []byte{1, 2, 3}, nil },
	} {
		r, err := identity.NewCSRFResolver(random)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tok, err := r.PreAuthCSRFToken(); err == nil || tok != "" {
			t.Fatalf("%s random: token=%q err=%v, want error and empty", name, tok, err)
		}
		rec := httptest.NewRecorder()
		if tok := r.EnsureCSRFToken(rec, httptest.NewRequest(http.MethodGet, "/", nil)); tok != "" || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s random Ensure = %q cookies=%v", name, tok, rec.Result().Cookies())
		}
		rec = httptest.NewRecorder()
		if tok := r.RotatePreAuthCSRFCookie(rec); tok != "" || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s random Rotate = %q cookies=%v", name, tok, rec.Result().Cookies())
		}
	}
	if _, err := identity.NewCSRFResolver(nil); err == nil {
		t.Fatal("nil random source accepted")
	}
	for _, bad := range []string{
		"", "short", strings.Repeat("A", 44), strings.Repeat("A", 42) + "=",
		strings.Repeat("a", 43), strings.Repeat("A", 42) + "+", strings.Repeat("A", 42) + "/",
	} {
		if identity.ValidCSRFTokenFormat(bad) {
			t.Errorf("malformed token %q accepted", bad)
		}
	}
}

func TestServiceCSRFTokenUsesInjectedRandomSource(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	svc, err := identity.New(st, suite, identity.WithRandomBytes(func(n int) ([]byte, error) {
		if n != 32 {
			t.Fatalf("service random requested %d bytes, want 32", n)
		}
		calls++
		return bytes.Repeat([]byte{byte(10 + calls)}, 32), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := svc.PreAuthCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	want := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{11}, 32))
	if tok != want || calls != 1 {
		t.Fatalf("service PreAuthCSRFToken = %q calls=%d, want %q/1", tok, calls, want)
	}
	rec := httptest.NewRecorder()
	if got := svc.EnsureCSRFToken(rec, httptest.NewRequest(http.MethodGet, "/", nil)); got != base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{12}, 32)) {
		t.Fatalf("service EnsureCSRFToken = %q", got)
	}
	if len(rec.Result().Cookies()) != 1 || rec.Result().Cookies()[0].Name != identity.CSRFCookieName {
		t.Fatalf("service EnsureCSRFToken cookies = %v", rec.Result().Cookies())
	}

	failSvc, err := identity.New(st, suite, identity.WithRandomBytes(func(int) ([]byte, error) {
		return nil, errors.New("rng down")
	}))
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := failSvc.PreAuthCSRFToken(); err == nil || tok != "" {
		t.Fatalf("failing service random = %q,%v", tok, err)
	}
	rec = httptest.NewRecorder()
	if got := failSvc.ResolveCSRFToken(httptest.NewRequest(http.MethodGet, "/", nil)); got != "" {
		t.Fatalf("failing service ResolveCSRFToken = %q", got)
	}
	if got := failSvc.EnsureCSRFToken(rec, httptest.NewRequest(http.MethodGet, "/", nil)); got != "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("failing service EnsureCSRFToken = %q cookies=%v", got, rec.Result().Cookies())
	}
	rec = httptest.NewRecorder()
	if got := failSvc.RotatePreAuthCSRFCookie(rec); got != "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("failing service RotatePreAuthCSRFCookie = %q cookies=%v", got, rec.Result().Cookies())
	}
}
