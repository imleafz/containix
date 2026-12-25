package server_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/server"
)

var uuidv7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestRequestIDOverridesClientHeader(t *testing.T) {
	h, err := server.NewHandler(config.Config{Role: config.RoleAll}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("X-Request-Id", "client-supplied-value")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status: %d", rec.Code)
	}
	got := rec.Header().Get("X-Request-Id")
	if got == "client-supplied-value" || !uuidv7.MatchString(got) {
		t.Fatalf("expected generated UUIDv7, got %q", got)
	}
	if server.RequestID(req.Context()) != "" {
		t.Fatal("original request context unexpectedly carried request id")
	}
}

func TestWorkerHandlerOnlyExposesOpsRoutes(t *testing.T) {
	h, err := server.NewHandler(config.Config{Role: config.RoleWorker}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/version", "/", "/static/placeholder.txt", "/internal/tunnel/x/stream"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 404 {
			t.Fatalf("worker path %s: expected 404, got %d", path, rec.Code)
		}
	}
}
