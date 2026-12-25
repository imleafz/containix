package httpx

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactingHandlerMasksSensitiveKeysAndSanitizesValues(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(NewRedactingHandler(slog.NewJSONHandler(&buf, nil))).With(
		"service", "containix",
		"Authorization", "Bearer global-secret",
	)
	logger.Info("login failed for user@example.com token cnx_0123456789abcdef0123456789abcdef0123456789\r\nnext",
		"password", "p@ssw0rd",
		"email", "alice@example.com",
		"cookie", "session=secret",
		"note", "contact bob@example.com with cnxn_abcdefghijklmnopqrstuvwxyz0123456789abcdefghij",
		slog.Group("auth",
			slog.String("token", "group-secret"),
			slog.String("user", "bob"),
		),
		"err", errors.New("db error user@example.com Bearer abcdefgh12345678\r\nSQL"),
	)
	raw := buf.String()
	for _, forbidden := range []string{
		"global-secret", "p@ssw0rd", "alice@example.com", "session=secret",
		"bob@example.com", "cnxn_abcdefghijklmnopqrstuvwxyz", "group-secret",
		"user@example.com", "cnx_0123456789", "abcdefgh12345678",
	} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("redacted log leaked %q: %s", forbidden, raw)
		}
	}
	lines := parseJSONLines(t, raw)
	if len(lines) != 1 {
		t.Fatalf("expected 1 log line, got %d", len(lines))
	}
	entry := lines[0]
	if entry["Authorization"] != Redacted || entry["password"] != Redacted || entry["email"] != Redacted || entry["cookie"] != Redacted {
		t.Fatalf("sensitive keys not redacted: %#v", entry)
	}
	if entry["service"] != "containix" {
		t.Fatalf("non-sensitive field altered: %#v", entry)
	}
	msg, _ := entry["msg"].(string)
	if strings.ContainsAny(msg, "\r\n") || !strings.Contains(msg, "login failed") {
		t.Fatalf("message not sanitized: %q", msg)
	}
	note, _ := entry["note"].(string)
	if strings.Contains(note, "bob@example.com") || !strings.Contains(note, "[REDACTED]") {
		t.Fatalf("note not redacted: %q", note)
	}
	auth, ok := entry["auth"].(map[string]any)
	if !ok || auth["token"] != Redacted || auth["user"] != "bob" {
		t.Fatalf("nested group redaction failed: %#v", entry["auth"])
	}
	errText, _ := entry["err"].(string)
	if strings.ContainsAny(errText, "\r\n") || strings.Contains(errText, "user@example.com") || strings.Contains(errText, "abcdefgh12345678") {
		t.Fatalf("error value not sanitized: %q", errText)
	}
}

func TestSecretValueRedactsInFormatAndSlog(t *testing.T) {
	secret := SecretValue("super-secret-material")
	if secret.String() != Redacted || fmt.Sprintf("%s/%v", secret, secret) != Redacted+"/"+Redacted {
		t.Fatalf("SecretValue formatting leaked: %q / %v", secret.String(), secret)
	}
	var buf bytes.Buffer
	logger := slog.New(NewRedactingHandler(slog.NewJSONHandler(&buf, nil)))
	logger.Info("startup", "credential", secret)
	if strings.Contains(buf.String(), "super-secret-material") || !strings.Contains(buf.String(), Redacted) {
		t.Fatalf("SecretValue log leaked: %s", buf.String())
	}
}

func TestNewRedactingHandlerIdempotentAndNilSafe(t *testing.T) {
	base := slog.NewJSONHandler(&bytes.Buffer{}, nil)
	wrapped := NewRedactingHandler(base)
	if _, ok := wrapped.(*RedactingHandler); !ok {
		t.Fatalf("expected *RedactingHandler, got %T", wrapped)
	}
	if again := NewRedactingHandler(wrapped); again != wrapped {
		t.Fatal("double wrapping must be idempotent")
	}
	if NewRedactingHandler(nil) == nil {
		t.Fatal("nil handler should wrap default logger")
	}
}
