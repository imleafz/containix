package app

import (
	"context"
	"strings"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
)

// settingsAuditRecorder 将 settings.Service 的强制审计钩子接入 #66 审计写入器，
// 与 settings.update 业务变更同事务写入，页面与 JSON API 共用同一路径。
type settingsAuditRecorder struct {
	writer *audit.Writer
}

var _ settings.AuditRecorder = settingsAuditRecorder{}

func (r settingsAuditRecorder) RecordSettingsUpdate(ctx context.Context, tx store.Tx, ev settings.AuditEvent) error {
	if r.writer == nil {
		return nil
	}
	var actorID *string
	if id := strings.TrimSpace(ev.ActorID); id != "" {
		actorID = &id
	}
	_, err := r.writer.AppendTx(ctx, tx, audit.Entry{
		Action:       string(audit.ActionSettingsUpdated),
		Outcome:      audit.OutcomeSuccess,
		ActorType:    ev.ActorType,
		ActorID:      actorID,
		ResourceType: string(audit.ResourceSettings),
		ResourceID:   settings.AuditResourceIDSystemSettings,
		Details: map[string]any{
			"route_id": ev.RouteID,
			"reason":   ev.Reason,
			"changes":  ev.Changes,
			"version":  ev.Version,
		},
		RequestID: ev.RequestID,
	})
	return err
}
