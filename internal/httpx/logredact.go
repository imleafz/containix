package httpx

import (
	"context"
	"log/slog"
)

// RedactingHandler 包装任意 slog.Handler，对日志字段名做敏感键过滤（口令、令牌、
// Cookie、Authorization、CSRF、邮箱等 -> [REDACTED]），清理字符串/错误值中的控制
// 字符、令牌与邮箱，并限制长度，防止日志注入与敏感信息泄露。
type RedactingHandler struct {
	next slog.Handler
}

// NewRedactingHandler 构造脱敏 slog.Handler；nil 时包装默认 logger。
func NewRedactingHandler(next slog.Handler) slog.Handler {
	if next == nil {
		next = slog.Default().Handler()
	}
	if _, ok := next.(*RedactingHandler); ok {
		return next
	}
	return &RedactingHandler{next: next}
}

func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *RedactingHandler) Handle(ctx context.Context, record slog.Record) error {
	clean := slog.NewRecord(record.Time, record.Level, SanitizeText(record.Message, 4096), record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		clean.AddAttrs(redactLogAttr(attr))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, 0, len(attrs))
	for _, attr := range attrs {
		redacted = append(redacted, redactLogAttr(attr))
	}
	return &RedactingHandler{next: h.next.WithAttrs(redacted)}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &RedactingHandler{next: h.next.WithGroup(name)}
}

func redactLogAttr(attr slog.Attr) slog.Attr {
	if attr.Equal(slog.Attr{}) {
		return attr
	}
	if IsSensitiveKey(attr.Key) {
		return slog.String(attr.Key, Redacted)
	}
	value := attr.Value
	switch value.Kind() {
	case slog.KindString:
		return slog.String(attr.Key, SanitizeText(value.String(), 4096))
	case slog.KindGroup:
		group := value.Group()
		redacted := make([]slog.Attr, 0, len(group))
		for _, child := range group {
			redacted = append(redacted, redactLogAttr(child))
		}
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(redacted...)}
	case slog.KindAny:
		if err, ok := value.Any().(error); ok && err != nil {
			return slog.String(attr.Key, SanitizeText(err.Error(), 1024))
		}
		return attr
	default:
		return attr
	}
}

// SecretValue 是统一的 slog.LogValuer/Stringer 打码类型：格式化与结构化日志
// 输出均固定为 [REDACTED]，避免秘密值意外进入日志。
type SecretValue string

// String 实现 fmt.Stringer。
func (s SecretValue) String() string { return Redacted }

// LogValue 实现 slog.LogValuer。
func (s SecretValue) LogValue() slog.Value { return slog.StringValue(Redacted) }
