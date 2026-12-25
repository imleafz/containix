package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestShutdownWaitsForInFlightRequest(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll, Addr: "127.0.0.1:0", ShutdownTimeout: 2 * time.Second}
	s, err := New(cfg, testLogger())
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

func TestShutdownTimeoutExceeded(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll, Addr: "127.0.0.1:0", ShutdownTimeout: 100 * time.Millisecond}
	s, err := New(cfg, testLogger())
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
