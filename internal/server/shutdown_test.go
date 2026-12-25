package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestShutdownWaitsForInFlightRequest(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll, Addr: "127.0.0.1:0", ShutdownTimeout: 2 * time.Second}
	s, err := New(cfg, testLogger(), WithAssets(internalTestAssets()))
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	s.http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("done\n"))
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	statusCh := make(chan int, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + s.Addr() + "/")
		if err != nil {
			statusCh <- 0
			return
		}
		_ = resp.Body.Close()
		statusCh <- resp.StatusCode
	}()
	<-started

	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	shutdownCh := make(chan error, 1)
	go func() { shutdownCh <- s.Shutdown(shutdownCtx) }()
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-shutdownCh:
		t.Fatalf("shutdown returned before in-flight request completed: %v", err)
	default:
	}
	close(release)
	if err := <-shutdownCh; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if got := <-statusCh; got != http.StatusOK {
		t.Fatalf("in-flight request status: %d", got)
	}
	if _, err := net.DialTimeout("tcp", s.Addr(), 300*time.Millisecond); err == nil {
		t.Fatal("listener still accepts connections after shutdown")
	}
}

// TestImmediateShutdownClosesListener 覆盖 Start 后立即 Shutdown 的竞态：
// http.Server.Serve 异步登记监听器，Shutdown 必须同步关闭底层 listener，
// 不能依赖 Serve goroutine 的延迟清理。
func TestImmediateShutdownClosesListener(t *testing.T) {
	for i := 0; i < 100; i++ {
		cfg := config.Config{Role: config.RoleAll, Addr: "127.0.0.1:0", ShutdownTimeout: time.Second}
		s, err := New(cfg, testLogger(), WithAssets(internalTestAssets()))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		addr := s.Addr()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = s.Shutdown(ctx)
		cancel()
		if err != nil {
			t.Fatalf("iteration %d shutdown: %v", i, err)
		}
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("iteration %d: listener %s still accepts connections immediately after Shutdown", i, addr)
		}
		if err := s.Wait(); err != nil {
			t.Fatalf("iteration %d serve result: %v", i, err)
		}
	}
}

// TestConcurrentImmediateShutdownDifferentPorts 在并发多端口场景下验证 Start/Shutdown 无串扰或端口残留。
func TestConcurrentImmediateShutdownDifferentPorts(t *testing.T) {
	const workers, iterations = 8, 10
	errCh := make(chan error, workers*iterations)
	var wg sync.WaitGroup
	for id := 0; id < workers; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				cfg := config.Config{Role: config.RoleAll, Addr: "127.0.0.1:0", ShutdownTimeout: time.Second}
				s, err := New(cfg, testLogger(), WithAssets(internalTestAssets()))
				if err != nil {
					errCh <- err
					return
				}
				if err := s.Start(); err != nil {
					errCh <- err
					return
				}
				addr := s.Addr()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				err = s.Shutdown(ctx)
				cancel()
				if err != nil {
					errCh <- err
					return
				}
				conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					errCh <- fmt.Errorf("worker %d iter %d: listener %s still accepts connections", id, i, addr)
					return
				}
				if err := s.Wait(); err != nil {
					errCh <- err
					return
				}
			}
		}(id)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestShutdownTimeoutExceeded(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll, Addr: "127.0.0.1:0", ShutdownTimeout: 100 * time.Millisecond}
	s, err := New(cfg, testLogger(), WithAssets(internalTestAssets()))
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	s.http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + s.Addr() + "/")
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err = s.Shutdown(shutdownCtx)
	close(release)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on shutdown timeout, got %v", err)
	}
}
