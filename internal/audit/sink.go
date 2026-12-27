package audit

import (
	"context"
	"errors"
	"log/slog"
	"net"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
)

// ErrSinkUnavailable 表示审计 Sink 未配置写入器；按 fail-closed 返回 503。
var ErrSinkUnavailable = errors.New("audit: sink unavailable")

// Sink 适配 httpx.AuditSink 与 httpx.ErrorAuditSink：
// 认证失败、CSRF 失败、授权/对象拒绝与 elevation 事件同步落库。
// 业务成功审计由 service 在事务内经 Writer.AppendTx 写入。
type Sink struct {
	Writer  *Writer
	Logger  *slog.Logger
	Metrics *metrics.Baseline
}

var (
	_ httpx.AuditSink      = (*Sink)(nil)
	_ httpx.ErrorAuditSink = (*Sink)(nil)
)

// Record 实现 httpx.AuditSink；写入错误在 fail-closed 模式下经 RecordWithError 处理。
func (s *Sink) Record(ctx context.Context, ev httpx.AuditEvent) {
	_ = s.RecordWithError(ctx, ev)
}

// RecordWithError 同步写入网关事件并返回实际错误（无静默成功）；
// 仅对象层 404 的有界丢弃策略返回 nil，并登记 containix_audit_dropped_total。
func (s *Sink) RecordWithError(ctx context.Context, ev httpx.AuditEvent) error {
	if s == nil || s.Writer == nil {
		if s != nil && s.Metrics != nil {
			s.Metrics.AuditDropped.Inc("sink_unavailable")
		}
		return ErrSinkUnavailable
	}
	info, _ := httpx.ClientInfoFromContext(ctx)
	if info.IPString() == "" && ev.ClientIP != "" {
		info.ClientIP = parseClientIP(ev.ClientIP)
	}
	_, err := s.Writer.RecordSecurityEvent(ctx, ev, info)
	if errors.Is(err, ErrAuditDropped) {
		return nil
	}
	return err
}

func parseClientIP(raw string) net.IP {
	if ip := net.ParseIP(raw); ip != nil {
		return ip
	}
	return nil
}
