// 包 app 是 containix 服务端的组合根：装配配置、结构化日志、HTTP 服务与角色生命周期。
package app

import (
	"io"
	"log/slog"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/version"
)

const serviceName = "containix"

// NewLogger 构造 stdout slog JSON 日志器，带固定 service/version/role 字段与 UTC 时间戳。
func NewLogger(w io.Writer, level slog.Level, role config.Role) *slog.Logger {
	handler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.TimeValue(t.UTC())
				}
			}
			return a
		},
	})
	return slog.New(httpx.NewRedactingHandler(handler)).With(
		"service", serviceName,
		"version", version.Version,
		"role", string(role),
	)
}
