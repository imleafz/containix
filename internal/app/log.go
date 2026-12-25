// 包 app 是 containix 服务端的组合根：装配配置、结构化日志、HTTP 服务与角色生命周期。
package app

import (
	"io"
	"log/slog"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/version"
)

const serviceName = "containix"

// NewLogger 构造 stdout slog JSON 日志器，带固定 service/version/role 字段。
func NewLogger(w io.Writer, level slog.Level, role config.Role) *slog.Logger {
	handler := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})
	return slog.New(handler).With(
		"service", serviceName,
		"version", version.Version,
		"role", string(role),
	)
}
