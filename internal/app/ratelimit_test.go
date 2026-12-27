package app_test

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/server"
)

func TestAppDefaultRateLimiterInjectionAndFailClosed(t *testing.T) {
	fixed := time.Unix(1_700_000_000, 0)
	env := map[string]string{
		opsbaseline.EnvDataDir:    t.TempDir(),
		opsbaseline.EnvAddr:       "127.0.0.1:0",
		opsbaseline.EnvWorkerAddr: "127.0.0.1:0",
	}
	vars := make([]string, 0, len(env))
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	cfg, err := config.LoadFromEnviron(vars)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	defer func() { _ = cfg.Close() }()
	log := app.NewLogger(io.Discard, cfg.LogLevel, cfg.Role)
	opts := append(appTestOptions(), server.WithClock(func() time.Time { return fixed }))
	a, err := app.New(cfg, log, opts...)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	if err := a.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	waitCh := make(chan error, 1)
	go func() { waitCh <- a.Wait(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-waitCh:
			if err != nil {
				t.Errorf("wait app: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("app did not shut down in time")
		}
	})

	client := &http.Client{Timeout: 3 * time.Second}
	get := func() *http.Response {
		resp, err := client.Get("http://" + a.Addr() + "/api/v1/auth/csrf")
		if err != nil {
			t.Fatalf("GET auth csrf: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	for i := 0; i < 20; i++ {
		if resp := get(); resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate limited", i+1)
		}
	}
	resp := get()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "3" {
		t.Fatalf("21st auth csrf = %d Retry-After=%q, want 429/3", resp.StatusCode, resp.Header.Get("Retry-After"))
	}

	// 显式 nil 限流器在 app 组合根启动时 fail-closed。
	cfg2, err := config.LoadFromEnviron([]string{
		opsbaseline.EnvDataDir + "=" + t.TempDir(),
		opsbaseline.EnvAddr + "=127.0.0.1:0",
		opsbaseline.EnvWorkerAddr + "=127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("load config 2: %v", err)
	}
	defer func() { _ = cfg2.Close() }()
	badOpts := append(appTestOptions(), server.WithRateLimiter(nil))
	if _, err := app.New(cfg2, app.NewLogger(io.Discard, cfg2.LogLevel, cfg2.Role), badOpts...); err == nil {
		t.Fatal("app.New accepted nil rate limiter; want fail-closed startup error")
	}
}
