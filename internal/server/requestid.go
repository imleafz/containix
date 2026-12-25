package server

import (
	"context"

	"github.com/imleafz/containix/internal/httpx"
)

// NewRequestID 生成 RFC 9562 UUIDv7（48 位 UTC 毫秒时间戳 + 随机位）；
// 随机源失败时返回安全回退值（由 httpx 中间件记录告警与指标）。
func NewRequestID() string { return httpx.NewRequestID() }

// RequestID 从请求上下文读取组合根生成的请求 ID。
func RequestID(ctx context.Context) string { return httpx.RequestID(ctx) }
