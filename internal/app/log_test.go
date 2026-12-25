package app_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/httpx"
)

func TestNewLoggerRedactsSensitiveFields(t *testing.T) {
	var buf bytes.Buffer
	logger := app.NewLogger(&buf, slog.LevelInfo, config.RoleAll)
	logger.Info("test event",
		"Authorization", "Bearer secret-token",
		"password", "p@ssw0rd",
		"note", "contact user@example.com",
		"credential", httpx.SecretValue("raw-secret"),
	)
	logs := buf.String()
	for _, forbidden := range []string{"secret-token", "p@ssw0rd", "user@example.com", "raw-secret"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("app logger leaked %q: %s", forbidden, logs)
		}
	}
	if !strings.Contains(logs, `"Authorization":"[REDACTED]"`) || !strings.Contains(logs, `"password":"[REDACTED]"`) {
		t.Fatalf("sensitive fields not redacted: %s", logs)
	}
	if !strings.Contains(logs, `"service":"containix"`) || !strings.Contains(logs, `"role":"all"`) {
		t.Fatalf("fixed logger fields missing: %s", logs)
	}
}
