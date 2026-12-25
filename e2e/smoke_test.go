package e2e

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSmoke 使用统一 chromedp harness 的最小冒烟示例；关键工作流由后续用例补充，
// 可选界面交互由 OpenChamber Web 在开发和验收阶段人工完成。
func TestSmoke(t *testing.T) {
	requireE2E(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>Containix</title><h1 id='ok'>ready</h1>"))
	}))
	defer srv.Close()

	b := NewBrowser(t)
	b.Navigate(srv.URL)
	b.WaitVisible("#ok")
	if title := b.EvalString("document.title"); !strings.Contains(title, "Containix") {
		t.Fatalf("unexpected title: %q", title)
	}
	b.AssertNoProblems()
}
