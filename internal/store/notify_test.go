package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCurrentMillisBothDialects(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.init(t)
		before := time.Now().UnixMilli()
		got, err := s.CurrentMillis(context.Background())
		if err != nil {
			t.Fatalf("CurrentMillis: %v", err)
		}
		after := time.Now().UnixMilli()
		if got < before-2000 || got > after+2000 {
			t.Fatalf("CurrentMillis=%d not near wall clock [%d,%d]", got, before, after)
		}
		var expr int64
		if err := s.QueryRow(context.Background(), "SELECT "+CurrentMillisExpr(dialect)).Scan(&expr); err != nil {
			t.Fatalf("expr query: %v", err)
		}
		if expr != got && (expr < before-2000 || expr > after+2000) {
			t.Fatalf("expression time=%d unexpected", expr)
		}
	})
}

func TestNotifyChannelValidationAndDialectGuard(t *testing.T) {
	for _, bad := range []string{"", "Bad", "has space", "a-b", strings.Repeat("a", 64)} {
		if err := ValidateNotifyChannel(bad); err == nil {
			t.Errorf("ValidateNotifyChannel(%q) expected error", bad)
		}
	}
	for _, good := range []string{"containix_events", "a", "ch_123"} {
		if err := ValidateNotifyChannel(good); err != nil {
			t.Errorf("ValidateNotifyChannel(%q): %v", good, err)
		}
	}

	db := newSQLiteTestDB(t)
	s := db.init(t)
	if err := s.ListenPostgres(context.Background(), "containix_events", nil, nil); !errors.Is(err, ErrPostgresOnly) {
		t.Fatalf("sqlite ListenPostgres error=%v, want ErrPostgresOnly", err)
	}
	if err := s.NotifyPostgres(context.Background(), "containix_events", "1"); !errors.Is(err, ErrPostgresOnly) {
		t.Fatalf("sqlite NotifyPostgres error=%v, want ErrPostgresOnly", err)
	}
}

func TestPostgresListenNotifyAndPayloadLimit(t *testing.T) {
	db := newPostgresTestDB(t)
	s := db.init(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := s.NotifyPostgres(ctx, "bad channel", "1"); err == nil {
		t.Fatal("expected invalid channel error")
	}
	if err := s.NotifyPostgres(ctx, "containix_events", strings.Repeat("x", MaxNotifyPayloadBytes+1)); err == nil {
		t.Fatal("expected payload size error")
	}
	if err := s.ListenPostgres(ctx, "bad channel", nil, nil); err == nil {
		t.Fatal("expected invalid channel error")
	}

	// 独立 channel 避免与其他并行测试 schema 的通知串扰。
	channel := "containix_t_events"
	ready := make(chan struct{})
	got := make(chan string, 1)
	listenCtx, stop := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.ListenPostgres(listenCtx, channel, func() { close(ready) }, func(payload string) {
			select {
			case got <- payload:
			default:
			}
		})
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not become ready")
	}
	notifyCtx, notifyCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer notifyCancel()
	if err := s.NotifyPostgres(notifyCtx, channel, "42"); err != nil {
		t.Fatalf("NotifyPostgres: %v", err)
	}
	select {
	case payload := <-got:
		if payload != "42" {
			t.Fatalf("payload=%q, want 42", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("notification not received")
	}
	stop()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenPostgres cancel returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not stop on context cancel")
	}
}
