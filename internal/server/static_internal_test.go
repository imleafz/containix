package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/imleafz/containix/internal/ui"
)

func staticFixture(t *testing.T) (fstest.MapFS, ui.Assets) {
	t.Helper()
	js := []byte("console.log('ok')\n")
	css := []byte(".cx-island{}\n")
	placeholder := []byte("placeholder\n")
	jsFile := "app-0123456789abcdef.js"
	cssFile := "app-abcdef012345.css"
	jsSum := sha256.Sum256(js)
	cssSum := sha256.Sum256(css)
	assets := ui.Assets{
		JS:  ui.GeneratedDir + jsFile,
		CSS: ui.GeneratedDir + cssFile,
		Files: map[string]ui.Asset{
			ui.GeneratedDir + jsFile:  {File: jsFile, URL: ui.GeneratedDir + jsFile, SHA256: hex.EncodeToString(jsSum[:])},
			ui.GeneratedDir + cssFile: {File: cssFile, URL: ui.GeneratedDir + cssFile, SHA256: hex.EncodeToString(cssSum[:])},
		},
	}
	fsys := fstest.MapFS{
		"placeholder.txt":             {Data: placeholder},
		"generated/" + jsFile:         {Data: js},
		"generated/" + cssFile:        {Data: css},
		"generated/extra-unlisted.js": {Data: []byte("unlisted\n")},
		"generated/manifest.json":     {Data: []byte("{}\n")},
		"plain.txt":                   {Data: []byte("hello\n")},
		"nested/page.txt":             {Data: []byte("nested\n")},
	}
	return fsys, assets
}

func TestStaticHandlerETagCacheAndRejections(t *testing.T) {
	fsys, assets := staticFixture(t)
	h := staticHandler(fsys, assets)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/static/generated/app-0123456789abcdef.js", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("hashed asset status = %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("hashed asset cache = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("js content type = %q", got)
	}
	etag := rec.Header().Get("ETag")
	sum := sha256.Sum256([]byte("console.log('ok')\n"))
	if etag != `"`+hex.EncodeToString(sum[:])+`"` || len(etag) < 3 || etag[0] == 'W' {
		t.Fatalf("hashed asset ETag not strong content hash: %q", etag)
	}
	if rec.Body.String() != "console.log('ok')\n" {
		t.Fatalf("js body = %q", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/static/generated/app-abcdef012345.css", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/css; charset=utf-8" ||
		rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("css asset = %d headers=%v", rec.Code, rec.Header())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/static/placeholder.txt", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "public, max-age=3600" ||
		rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("placeholder asset = %d headers=%v", rec.Code, rec.Header())
	}
	etag = rec.Header().Get("ETag")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/static/placeholder.txt", nil)
	req.Header.Set("If-None-Match", `"other", `+etag)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Fatalf("conditional GET = %d body=%q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodHead, "http://example.test/static/generated/app-0123456789abcdef.js", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD asset = %d bodyLen=%d headers=%v", rec.Code, rec.Body.Len(), rec.Header())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://example.test/static/generated/app-0123456789abcdef.js", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST static = %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	// 仅清单列出的文件可服务：未列出的嵌入文件、旧固定名、清单本身、目录与穿越全部 404。
	for _, path := range []string{
		"/static/missing.txt",
		"/static/../secret.txt",
		"/static/nested/",
		"/static/plain.txt",
		"/static/generated/extra-unlisted.js",
		"/static/generated/manifest.json",
		"/static/app.js",
		"/static/app.css",
		"/static/generated/",
	} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.test/static/x", nil)
		req.URL.Path = path
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("static %s = %d, want 404", path, rec.Code)
		}
	}
}

func TestStaticHandlerIntegrityMismatchFailClosed(t *testing.T) {
	fsys, assets := staticFixture(t)
	for url, asset := range assets.Files {
		asset.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
		assets.Files[url] = asset
	}
	h := staticHandler(fsys, assets)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/static/generated/app-0123456789abcdef.js", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("tampered asset served: %d", rec.Code)
	}
}
