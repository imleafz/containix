package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestStaticHandlerETagCacheAndRejections(t *testing.T) {
	fsys := fstest.MapFS{
		"app-12345678.js": {Data: []byte("console.log('ok')\n")},
		"plain.txt":       {Data: []byte("hello\n")},
		"nested/page.txt": {Data: []byte("nested\n")},
	}
	h := staticHandler(fsys)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/static/app-12345678.js", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("hashed asset status = %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("hashed asset cache = %q", got)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || etag[0] != '"' {
		t.Fatalf("hashed asset ETag = %q", etag)
	}
	if rec.Header().Get("Content-Type") == "" {
		t.Fatal("missing content type")
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/static/plain.txt", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("plain asset = %d cache=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	etag = rec.Header().Get("ETag")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://example.test/static/plain.txt", nil)
	req.Header.Set("If-None-Match", `"other", `+etag)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Fatalf("conditional GET = %d body=%q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodHead, "http://example.test/static/plain.txt", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD static = %d bodyLen=%d", rec.Code, rec.Body.Len())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://example.test/static/plain.txt", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST static = %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	for _, path := range []string{"/static/missing.txt", "/static/../secret.txt", "/static/nested/"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.test/static/x", nil)
		req.URL.Path = path
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("static %s = %d, want 404", path, rec.Code)
		}
	}
}
