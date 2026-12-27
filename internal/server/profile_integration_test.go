package server_test

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func testAvatarPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 9), G: uint8(y * 5), B: uint8((x + y) * 3), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestServerProfileAndAvatarWiringThroughGateway(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	avatarRoot := t.TempDir()
	avatarStore, err := storage.New(avatarRoot)
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	t.Cleanup(func() { _ = avatarStore.Close() })
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := identity.New(st, suite, identity.WithAvatarStore(avatarStore))
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()), server.WithIdentity(svc))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	reg, regErr := svc.Register(t.Context(), identity.RegisterInput{
		Email: "admin@example.com", Password: "correct horse battery staple", DisplayName: "Admin",
	})
	if regErr != nil {
		t.Fatalf("register: %+v", regErr)
	}
	login, loginErr := svc.Login(t.Context(), "admin@example.com", "correct horse battery staple")
	if loginErr != nil || login.Session == nil {
		t.Fatalf("login: %+v err=%+v", login, loginErr)
	}
	origin := "https://app.example.com"
	csrf := identity.SessionCSRFToken(login.Session.Token)
	sessionCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: login.Session.Token},
		{Name: identity.CSRFCookieName, Value: csrf},
	}
	do := func(method, path string, body []byte, contentType string, csrfHeader string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, bytes.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("Origin", origin)
		if csrfHeader != "" {
			req.Header.Set(identity.CSRFHeaderName, csrfHeader)
		}
		for _, c := range sessionCookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 服务器默认组合的 CSRF 校验器覆盖 api.profile.*：缺 CSRF 403，带派生 CSRF 成功。
	rec := do(http.MethodPatch, "/api/v1/profile", []byte(`{"display_name":"Gateway"}`), "application/json", "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"CSRF_FAILED"`) {
		t.Fatalf("profile patch without csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPatch, "/api/v1/profile", []byte(`{"display_name":"Gateway"}`), "application/json", csrf)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") == "" {
		t.Fatalf("profile patch = %d body=%s headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.Success {
		t.Fatalf("profile patch envelope = %s err=%v", rec.Body.String(), err)
	}
	var updated identity.User
	if err := json.Unmarshal(env.Data, &updated); err != nil || updated.DisplayName != "Gateway" ||
		updated.ID != reg.User.ID || updated.AvatarKey != nil {
		t.Fatalf("profile patch user = %+v err=%v", updated, err)
	}

	// 头像上传 + GET /files/avatars/{name}（fragment 路由 + 会话 Cookie 认证）。
	rec = do(http.MethodPost, "/api/v1/profile/avatar", testAvatarPNG(t, 16, 16), "image/png", csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("avatar upload = %d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(decodeServerEnvelope(t, rec).Data, &updated); err != nil || updated.AvatarURL == nil {
		t.Fatalf("avatar upload user = %+v err=%v", updated, err)
	}
	avatarPath := *updated.AvatarURL
	// 匿名读取 401（JSON 错误外壳 + 非 HTML CSP）；会话读取 200 + 正确头。
	req := httptest.NewRequest(http.MethodGet, origin+avatarPath, nil)
	anon := httptest.NewRecorder()
	h.ServeHTTP(anon, req)
	if anon.Code != http.StatusUnauthorized ||
		anon.Header().Get("Content-Type") != core.ContentTypeJSON ||
		anon.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML ||
		anon.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("anonymous avatar read = %d headers=%v body=%s", anon.Code, anon.Header(), anon.Body.String())
	}
	if env := decodeServerEnvelope(t, anon); env.Code != core.CodeUnauthenticated {
		t.Fatalf("anonymous avatar envelope = %+v", env)
	}
	req = httptest.NewRequest(http.MethodGet, origin+avatarPath, nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: login.Session.Token})
	read := httptest.NewRecorder()
	h.ServeHTTP(read, req)
	if read.Code != http.StatusOK || read.Header().Get("Content-Type") != "image/png" ||
		read.Header().Get("Cache-Control") != "private, max-age=3600" || read.Header().Get("ETag") == "" ||
		read.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML ||
		read.Header().Get("X-Content-Type-Options") != "nosniff" ||
		read.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("avatar read = %d headers=%v", read.Code, read.Header())
	}
	if _, err := png.Decode(bytes.NewReader(read.Body.Bytes())); err != nil {
		t.Fatalf("served avatar is not valid png: %v", err)
	}
	// 未知查询参数 422 unknown_parameter，同样使用 JSON 外壳与非 HTML CSP。
	req = httptest.NewRequest(http.MethodGet, origin+avatarPath+"?bogus=1", nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: login.Session.Token})
	queryRec := httptest.NewRecorder()
	h.ServeHTTP(queryRec, req)
	if queryRec.Code != http.StatusUnprocessableEntity ||
		queryRec.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML ||
		!strings.Contains(queryRec.Body.String(), `"field":"bogus"`) ||
		!strings.Contains(queryRec.Body.String(), `"code":"unknown_parameter"`) {
		t.Fatalf("avatar unknown query = %d headers=%v body=%s", queryRec.Code, queryRec.Header(), queryRec.Body.String())
	}
	// 弱 If-None-Match 按 RFC 弱比较返回 304。
	req = httptest.NewRequest(http.MethodGet, origin+avatarPath, nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: login.Session.Token})
	req.Header.Set("If-None-Match", "W/"+read.Header().Get("ETag"))
	weak304 := httptest.NewRecorder()
	h.ServeHTTP(weak304, req)
	if weak304.Code != http.StatusNotModified || weak304.Body.Len() != 0 ||
		weak304.Header().Get("ETag") != read.Header().Get("ETag") ||
		weak304.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML {
		t.Fatalf("avatar weak 304 = %d headers=%v", weak304.Code, weak304.Header())
	}
	// 删除头像 -> 204 且读取 404（JSON 错误外壳 + 非 HTML CSP，不泄露宿主路径）。
	rec = do(http.MethodDelete, "/api/v1/profile/avatar", nil, "", csrf)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("avatar delete = %d body=%q", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, origin+avatarPath, nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: login.Session.Token})
	missing := httptest.NewRecorder()
	h.ServeHTTP(missing, req)
	if missing.Code != http.StatusNotFound ||
		missing.Header().Get("Content-Type") != core.ContentTypeJSON ||
		missing.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML ||
		strings.Contains(missing.Body.String(), avatarRoot) {
		t.Fatalf("deleted avatar read = %d headers=%v body=%s", missing.Code, missing.Header(), missing.Body.String())
	}
	if env := decodeServerEnvelope(t, missing); env.Code != core.CodeNotFound || len(env.Data) != 0 {
		t.Fatalf("deleted avatar envelope = %+v", env)
	}
}
