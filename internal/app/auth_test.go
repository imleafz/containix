package app_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/identity"
)

func TestAppWithStoreWiresIdentityAuthRoutes(t *testing.T) {
	cfg, _ := sqliteAppConfig(t, nil)
	st := openAppStore(t, cfg)
	buf := &syncBuffer{}
	log := app.NewLogger(buf, cfg.LogLevel, cfg.Role)
	a, err := app.NewWithStore(cfg, log, st, appTestOptions()...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("NewWithStore: %v", err)
	}
	if a.Identity() == nil {
		t.Fatal("App.Identity() nil after NewWithStore")
	}
	if err := a.Start(); err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("Start: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	waitCh := make(chan error, 1)
	go func() { waitCh <- a.Wait(runCtx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-waitCh:
			if err != nil {
				t.Errorf("app wait: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("app did not shut down in time")
		}
	})

	base := "http://" + a.Addr()
	client := &http.Client{Timeout: 5 * time.Second}
	csrf := identity.SessionCSRFToken("app-auth-test-seed")
	do := func(method, path, body string, cookies []*http.Cookie, csrfHeader string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrfHeader != "" {
			req.Header.Set(identity.CSRFHeaderName, csrfHeader)
		}
		for _, c := range cookies {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(raw)
	}
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: csrf}}
	resp, body := do(http.MethodPost, "/api/v1/auth/register",
		`{"email":"admin@example.com","password":"correct horse battery staple","display_name":"Admin"}`,
		preCookies, csrf)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register = %d body=%s", resp.StatusCode, body)
	}
	resp, body = do(http.MethodPost, "/api/v1/auth/login",
		`{"email":"admin@example.com","password":"correct horse battery staple"}`, preCookies, csrf)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d body=%s", resp.StatusCode, body)
	}
	var sessionToken, csrfToken string
	for _, c := range resp.Cookies() {
		switch c.Name {
		case identity.SessionCookieName:
			sessionToken = c.Value
		case identity.CSRFCookieName:
			csrfToken = c.Value
		}
	}
	if sessionToken == "" || csrfToken == "" {
		t.Fatalf("login cookies missing: %+v", resp.Cookies())
	}
	resp, body = do(http.MethodGet, "/api/v1/auth/me", "", []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionToken}}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"email":"admin@example.com"`) {
		t.Fatalf("me = %d body=%s", resp.StatusCode, body)
	}
	// app.NewWithStore 默认注入真实授权引擎：首用户 platform_admin 可获取平台作用域访问面。
	resp, body = do(http.MethodGet, "/api/v1/access-surface", "", []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionToken}}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"scope":"platform"`) || !strings.Contains(body, `"permissions":["*"]`) {
		t.Fatalf("access-surface = %d body=%s", resp.StatusCode, body)
	}
	resp, body = do(http.MethodPost, "/api/v1/auth/logout", "", []*http.Cookie{
		{Name: identity.SessionCookieName, Value: sessionToken},
		{Name: identity.CSRFCookieName, Value: csrfToken},
	}, csrfToken)
	if resp.StatusCode != http.StatusNoContent || body != "" {
		t.Fatalf("logout = %d body=%q", resp.StatusCode, body)
	}
	logs := buf.String()
	for _, secret := range []string{"correct horse battery staple", sessionToken, csrfToken, "password_hash"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("application logs leaked secret %q: %s", secret, logs)
		}
	}
}
