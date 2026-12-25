// Package worker 实现数据库任务队列、任务生命周期与 worker 运行时。
//
// 约定（ADR 0015/0027）：
//   - tasks 状态机 queued → running → succeeded | failed | canceled；queued 可由用户
//     直接取消；运行中取消写入 cancel_requested，由 worker 心跳/检查点协作取消。
//   - PostgreSQL 用 FOR UPDATE SKIP LOCKED 认领；SQLite 单进程用 BEGIN IMMEDIATE +
//     进程内互斥认领；认领写入 lease_owner/lease_id/lease_expires_at（默认 60s）并
//     递增 attempts；运行心跳默认 20s；所有状态更新带 (id, lease_owner, lease_id)
//     与未过期条件（围栏），旧持有者影响 0 行即停止且不得写结果。
//   - 重试默认最多 3 次尝试（含首次）；可重试失败回 queued 并按 2s 指数 ×2 封顶 5m
//     ±20% 抖动设置 available_at；永久错误直接 failed。leader 每 10s 及启动时回收
//     租约过期 running 任务；SQLite 启动回收上一实例遗留 running 行。
//   - 优雅停机立即停止认领，宽限期内等待运行任务完成；到期取消执行并在未达尝试
//     上限时回队、否则 failed（worker_shutdown），释放租约。
//   - 至少一次交付；处理器必须幂等或可检查点续作。任务负载顶层 `_containix_*` 为
//     平台保留键（如 _containix_idempotency），处理器经 Execution.Payload 只看到业务字段。
package worker

import (
	"math/rand/v2"
	"time"
)

// 默认任务队列/重试参数（ADR 0015）。
const (
	DefaultMaxAttempts       int64 = 3
	DefaultBackoffBase             = 2 * time.Second
	DefaultBackoffCap              = 5 * time.Minute
	DefaultBackoffJitter           = 0.2
	DefaultLeaseDuration           = 60 * time.Second
	DefaultRenewInterval           = 20 * time.Second
	DefaultTaskRetention           = 7 * 24 * time.Hour
	DefaultClaimPollInterval       = 500 * time.Millisecond
	DefaultConcurrency             = 4
	DefaultSweepInterval           = 10 * time.Second
	DefaultFinishedTaskPrune       = time.Hour
)

// CalculateBackoff 计算第 attempt 次尝试失败后的重试延迟（attempt 从 1 开始）。
// 基数 base 按 ×2 指数增长并在应用抖动前封顶 max；抖动幅度为 ±jitter（0..1）。
// randFloat 返回 [0,1) 随机数；nil 时使用 math/rand/v2 全局并发安全源。
func CalculateBackoff(attempt int64, base, max time.Duration, jitter float64, randFloat func() float64) time.Duration {
	if base <= 0 {
		return 0
	}
	if max <= 0 {
		max = base
	}
	if attempt < 1 {
		attempt = 1
	}
	delay := base
	for i := int64(1); i < attempt; i++ {
		if delay >= max {
			delay = max
			break
		}
		if delay > max/2 {
			delay = max
			break
		}
		delay *= 2
	}
	if delay > max {
		delay = max
	}
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 1 {
		jitter = 1
	}
	if jitter == 0 {
		return delay
	}
	var r float64
	if randFloat != nil {
		r = randFloat()
	} else {
		r = rand.Float64()
	}
	if r < 0 {
		r = 0
	}
	if r > 1 {
		r = 1
	}
	factor := 1 + jitter*(2*r-1)
	out := time.Duration(float64(delay) * factor)
	if out < 0 {
		return 0
	}
	return out
}
