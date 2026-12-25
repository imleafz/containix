package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// TestSmoke 是骨架阶段唯一的 E2E 测试；关键工作流在此逐步补充，
// 可选界面交互由 OpenChamber Web 在开发和验收阶段人工完成。
func TestSmoke(t *testing.T) {
	if os.Getenv("CONTAINIX_E2E") != "1" {
		t.Skip("set CONTAINIX_E2E=1 to run browser tests")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>Containix</title><h1 id='ok'>ready</h1>"))
	}))
	defer srv.Close()

	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	if os.Getenv("CONTAINIX_E2E_NO_SANDBOX") == "1" {
		opts = append(opts, chromedp.NoSandbox)
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancelAlloc()
	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()

	// 第一次 Run 会启动浏览器，因此不能给它设置超时。
	if _, err := chromedp.Run(ctx, chromedp.Navigate(srv.URL)); err != nil {
		t.Fatalf("navigate failed: %v", err)
	}

	actionCtx, cancelAction := context.WithTimeout(ctx, 15*time.Second)
	defer cancelAction()

	if _, err := chromedp.Run(actionCtx, chromedp.WaitVisible("#ok")); err != nil {
		t.Fatalf("wait for content failed: %v", err)
	}
	title, err := chromedp.Run(actionCtx, chromedp.Title())
	if err != nil {
		t.Fatalf("read title failed: %v", err)
	}
	if !strings.Contains(title, "Containix") {
		t.Fatalf("unexpected title: %q", title)
	}
}
