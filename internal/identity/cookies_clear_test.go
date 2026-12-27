package identity_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/identity"
)

func TestClearCookiePersistentFallbackAndHostAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	identity.ClearCookie(rec, identity.SessionCookieName, true)
	raw := rec.Header().Values("Set-Cookie")
	if len(raw) != 1 {
		t.Fatalf("Set-Cookie count = %d (%v)", len(raw), raw)
	}
	for _, want := range []string{
		identity.SessionCookieName + "=;",
		"Path=/",
		"Max-Age=0",
		"Expires=Thu, 01 Jan 1970 00:00:01 GMT",
		"Secure",
		"HttpOnly",
		"SameSite=Lax",
	} {
		if !strings.Contains(raw[0], want) {
			t.Fatalf("clear Set-Cookie missing %q: %s", want, raw[0])
		}
	}
	if strings.Contains(strings.ToLower(raw[0]), "domain=") {
		t.Fatalf("clear Set-Cookie must not set Domain: %s", raw[0])
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("parsed cookies = %v", cookies)
	}
	c := cookies[0]
	if c.Value != "" || c.MaxAge >= 0 || c.Expires.IsZero() || !c.Expires.Before(time.Now()) ||
		!c.Secure || c.Path != "/" || c.Domain != "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("clear cookie attrs = %+v", c)
	}
	// 模拟遗留持久化 Cookie：清除指令必须从标准 CookieJar 中移除同名 __Host- Cookie，
	// 不会回落为旧持久化值（Max-Age=0 + Expires 过期双保险）。
	u, err := url.Parse("https://app.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{
		Name: identity.SessionCookieName, Value: "persistent-old", Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 3600, Expires: time.Now().Add(time.Hour),
	}})
	jar.SetCookies(u, cookies)
	for _, c := range jar.Cookies(u) {
		if c.Name == identity.SessionCookieName {
			t.Fatalf("persistent session cookie survived clear: %+v", c)
		}
	}

	// CSRF Cookie 清除同样带持久化期双保险且保持非 HttpOnly。
	rec = httptest.NewRecorder()
	identity.ClearCookie(rec, identity.CSRFCookieName, false)
	raw = rec.Header().Values("Set-Cookie")
	if len(raw) != 1 || !strings.Contains(raw[0], "Max-Age=0") ||
		!strings.Contains(raw[0], "Expires=Thu, 01 Jan 1970 00:00:01 GMT") ||
		strings.Contains(raw[0], "HttpOnly") || !strings.Contains(raw[0], "Secure") ||
		!strings.Contains(raw[0], "SameSite=Lax") || !strings.Contains(raw[0], "Path=/") {
		t.Fatalf("csrf clear Set-Cookie = %v", raw)
	}
}
