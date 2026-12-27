package app

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui"
)

func TestNewWithStoreSettingsAuditRecorderWritesSameTransaction(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	cfg := config.Config{Role: config.RoleAll, StorageDir: t.TempDir()}
	a, err := NewWithStore(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, server.WithAssets(ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart":       "/static/generated/chart-0123456789ab.js",
			"upload":      "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	name := "Containix Audited"
	_, appErr := a.Settings().Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{SystemName: &name},
		ActorType:       "user",
		ActorID:         "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10",
		RequestID:       "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
		RouteID:         "page.admin.settings.post",
	})
	if appErr != nil {
		t.Fatalf("settings update: %v", appErr)
	}
	var action, outcome, resourceType, resourceID, details string
	err = st.QueryRow(context.Background(),
		`SELECT action, outcome, resource_type, resource_id, details FROM audit_logs WHERE action = 'settings.updated'`,
	).Scan(&action, &outcome, &resourceType, &resourceID, &details)
	if err != nil {
		t.Fatalf("audit row missing: %v", err)
	}
	if action != "settings.updated" || outcome != "success" || resourceType != "settings" || resourceID != "1" {
		t.Fatalf("audit row = %q/%q/%q/%q details=%s", action, outcome, resourceType, resourceID, details)
	}
	for _, want := range []string{`"route_id":"page.admin.settings.post"`, `"system_name"`, `"version":2`} {
		if !strings.Contains(details, want) {
			t.Errorf("details missing %q: %s", want, details)
		}
	}
	if strings.Contains(details, name) {
		t.Errorf("audit details must not include field values: %s", details)
	}
	// 成功指标经 audit.Writer.Commit 在真正提交后计数一次（失败/回滚不计数）。
	exposed := a.srv.Metrics().Registry.Expose()
	if !strings.Contains(exposed, `containix_audit_writes_total{outcome="success"} 1`) {
		t.Fatalf("audit success metric missing or wrong: %s", exposed)
	}
	// 版本冲突回滚不应计数成功审计写入。
	_, conflictErr := a.Settings().Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{SystemName: &name},
		ActorType:       "user",
		ActorID:         "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10",
		RouteID:         "page.admin.settings.post",
	})
	if conflictErr == nil || conflictErr.Code != core.CodeVersionConflict {
		t.Fatalf("expected version conflict, got %v", conflictErr)
	}
	if exposed := a.srv.Metrics().Registry.Expose(); !strings.Contains(exposed, `containix_audit_writes_total{outcome="success"} 1`) {
		t.Fatalf("rolled-back update inflated audit success metric: %s", exposed)
	}
}
