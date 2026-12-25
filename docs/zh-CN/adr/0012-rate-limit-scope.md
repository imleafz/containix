# ADR 0012：限流范围与失败语义

[English](../../en/adr/0012-rate-limit-scope.md)

> 状态：草案（待评审）

## 背景

矩阵 AUTH-11 要求认证/凭据类端点独立限流、超限返回 `429 RATE_LIMIT_EXCEEDED` + `Retry-After`、探针/SSE/WS/日志流/内部转发豁免，并明确计数范围由 #30/#32 决定；旧实现为按副本本地令牌桶，标记为“架构约束候选”回归本决策。需要决定是否做跨副本精确配额、豁免范围与失败语义。

## 决策

- 定位为按副本进程内内存令牌桶，不落库、不引入 Redis/PostgreSQL 计数表、不做跨副本协调。多副本实际全局额度约为单副本配置 × 活跃副本数；需要精确全局限额时由入口反向代理/网关叠加。进程重启计数清零。
- 计数范围：
  - Web 与 API 的认证/凭据类端点（登录、注册、MFA 校验、密码重置/修改、SSO 回调/兑换等）使用独立档位，同时按客户端 IP 与目标账号/标识两个维度计数；默认 IP 20/min 突发 20、账号 10/min 突发 10。
  - 全部 `/api/v1` 非豁免路由使用默认档位，按已认证主体（会话/API Key ID）计数，未认证按客户端 IP；默认 300/min 突发 60。
  - `POST /api/v1/utils/git-test` 固定 10/min（TOOL-01）。
  - 豁免不计入：`/health`、`/ready`、`/metrics`、`/internal/*`、SSE/WS 与日志流端点（建连/升级与消息均不计）；Web 只读页面与静态资源不归应用层限流器计数。
- 键与内存：主体 ID/哈希或经可信代理解析的客户端 IP；禁止明文令牌作为键；桶空闲 10 分钟过期，单副本上限 10 万桶，超限 LRU 淘汰并记指标。
- 响应与审计：超限返回 429、`RATE_LIMIT_EXCEEDED`、整数秒 `Retry-After`（≥1）；限流拒绝不写审计日志（防止审计洪泛），仅结构化日志/指标；认证失败仍按 AUD-01 审计。
- 失败语义：限流器是 DoS 缓解而非授权边界；内部错误 fail-open（记录 warning/指标）并继续认证/授权（仍 fail-closed）；超限请求本身按 429 拒绝；不因限流器故障放行认证绕过。
- 默认数值档位由 #32 复核并确认保持不变：认证 IP `20/min` 突发 `20`、认证账号 `10/min` 突发 `10`、API 默认 `300/min` 突发 `60`、`POST /api/v1/utils/git-test` 固定 `10/min` 突发 `10`；认证端点集合与账号维度键见[安全基线](../specs/security-baseline.md)第 9 节。范围、豁免、本地作用域与失败语义不可改变；后续变更需同步安全基线、决策表与本文。

## 备选方案

- PostgreSQL/Redis 全局限流：为每次请求增加数据库或外部依赖写入，数据库故障会放大为认证不可用，并引入新依赖，否决；精确全局配额交给入口网关。
- 全量 fail-closed 限流器（载入/存储异常即拒绝）：本地内存实现故障概率低，但会把限流器缺陷放大为全局不可用，且它不是授权边界，否决。
- 仅按账号限流、不按 IP：无法防护针对多账号的撞库/注册滥用，否决。
- 全站所有路由统一计数（含探针与 SSE）：探针/流式长连接会误触发 429 并影响可观测性与实时体验，否决。

## 后果

- 多副本下总量不是精确全局配额，安全文档与部署文档需说明；运维如需严格配额应在反代配置限流。
- 限流器状态丢失于重启，属于可接受的 DoS 缓解权衡；认证/授权边界仍由数据库事实与凭据校验保证。
- 测试覆盖桶算法、键组成、豁免路径、429 与 `Retry-After`、多副本独立计数及 fail-open（`internal/httpx`、`internal/ratelimit`）。

## 来源

- https://www.rfc-editor.org/rfc/rfc6585.html#section-4
- https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after
- https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
