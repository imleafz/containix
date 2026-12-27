// Package ratelimit 提供按副本进程内内存的令牌桶限流器，实现 httpx.RateLimiter
// 的两阶段执行（安全基线第 9 节、ADR 0012）。
//
// 设计约束：
//   - 不落库、不引入 Redis/PostgreSQL 计数表、不做跨副本协调；进程重启计数清零；
//   - 档位固定为认证 IP 20/min 突发 20、认证账号 10/min 突发 10、API 默认
//     300/min 突发 60、工具端点 10/min 突发 10；
//   - 桶键使用经可信代理解析并规范化的客户端 IP、归一化邮箱/用户 ID 的
//     SHA-256 哈希与主体 ID 的 SHA-256 哈希，禁止明文令牌/邮箱/用户输入作为
//     无界 map 键；
//   - 单锁保护 map + LRU 链表，桶空闲 10 分钟过期清理，单副本最多 10 万个桶，
//     超限按 LRU 淘汰并记录低基数指标；
//   - 内部错误通过 httpx.RateLimitResult.Err 返回并由网关 fail-open 记录告警，
//     同时递增 containix_rate_limit_errors_total。
package ratelimit
