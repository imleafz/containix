# ADR 0012：限流范围与失败语义

[English](../../en/adr/0012-rate-limit-scope.md)

> 状态：草案（待评审）

## 背景

矩阵 AUTH-11 要求认证/凭据类端点独立限流、超限返回 `429 RATE_LIMIT_EXCEEDED` + `Retry-After`、探针/SSE/WS/日志流/内部转发豁免，并明确计数范围由 #30/#32 决定；旧实现为按副本本地令牌桶，标记为“架构约束候选”回归本决策。需要决定是否做跨副本精确配额、豁免范围与失败语义。

## 决策

- 定位为按副本进程内内存令牌桶，不落库、不引入 Redis/PostgreSQL 计数表、不做跨副本协调。多副本实际全局额度约为单副本配置 × 活跃副本数；需要精确全局限额时由入口反向代理/网关叠加。进程重启计数清零。
- 计数范围与两阶段顺序：
  - **阶段一（预认证）**：在读取完整请求体与凭证校验之前，先按客户端 IP 执行兜底限流（认证端点用认证 IP 档、API 路由用 API 默认档、工具端点用工具档）。Web 与 API 的认证/凭据类端点（登录、注册、MFA 校验、TOTP 校验/启停、自助改密、SSO 回调/兑换等；v0.1.0 无公开自助密码重置）同时按客户端 IP 与目标账号/标识两个维度计数；默认 IP 20/min 突发 20、账号 10/min 突发 10。公开认证端点先以固定上限（64 KiB）有界读取/解析，仅当提取到通过 UTF-8/长度/格式校验的标识（归一化邮箱 ≤254 字节或已有用户 ID）时才检查账号档；缺省、超长、非 UTF-8、非法格式标识不创建账号桶，由输入校验返回 400/413/422 且已消耗 IP 桶；合法格式的未知账号照常计数（不枚举）。需要查表的标识在有界查找后、凭证/TOTP 校验前检查账号档，查找失败仅受 IP 档约束；有会话的凭据端点（如已认证用户改密、TOTP 启停）可在会话认证后、口令/TOTP 校验前补查账号档（账号键取会话用户 ID 哈希），仍属阶段一。
  - **阶段二（认证后、授权前）**：所有非认证/凭据类的 `/api/v1` 非豁免路由使用默认档位，按已认证主体（会话/API Key ID）计数；认证/凭据类端点只使用阶段一认证 IP/账号档，不再叠加 API 默认档；未认证 API 请求仅受阶段一 IP 兜底约束，已认证请求同时受阶段一 IP 兜底与阶段二主体档约束；默认 300/min 突发 60。
  - `POST /api/v1/utils/git-test` 固定 10/min 突发 10（TOOL-01）：阶段一 IP 兜底，阶段二认证后按主体计数。
  - 豁免不计入：`/health`、`/ready`、`/metrics`、`/internal/*`、SSE/WS 与日志流端点（建连/升级与消息均不计）；Web 只读页面与静态资源不归应用层限流器计数。
- 键与内存：主体 ID/哈希或经可信代理解析的客户端 IP；禁止明文令牌作为键；桶空闲 10 分钟过期，单副本上限 10 万桶，超限 LRU 淘汰并记指标。
- 响应与审计：超限返回 429、`RATE_LIMIT_EXCEEDED`、整数秒 `Retry-After`（≥1）；限流拒绝不写审计日志（防止审计洪泛），仅结构化日志/指标；认证失败仍按 AUD-01 审计。
- 失败语义：限流器是 DoS 缓解而非授权边界；内部错误 fail-open（记录 warning/指标）并继续认证/授权（仍 fail-closed）；超限请求本身按 429 拒绝；不因限流器故障放行认证绕过。
- 默认数值档位由 #32 形成草案（待评审）复核并保持默认：认证 IP `20/min` 突发 `20`、认证账号 `10/min` 突发 `10`、API 默认 `300/min` 突发 `60`、`POST /api/v1/utils/git-test` 固定 `10/min` 突发 `10`；两阶段顺序、认证端点集合、账号维度键与畸形标识处理见[安全基线](../specs/security-baseline.md)第 9 节。范围、豁免、本地作用域与失败语义不可改变；后续变更需同步安全基线、决策表与本文。

## 备选方案

- PostgreSQL/Redis 全局限流：为每次请求增加数据库或外部依赖写入，数据库故障会放大为认证不可用，并引入新依赖，否决；精确全局配额交给入口网关。
- 全量 fail-closed 限流器（载入/存储异常即拒绝）：本地内存实现故障概率低，但会把限流器缺陷放大为全局不可用，且它不是授权边界，否决。
- 仅按账号限流、不按 IP：无法防护针对多账号的撞库/注册滥用，否决。
- 全站所有路由统一计数（含探针与 SSE）：探针/流式长连接会误触发 429 并影响可观测性与实时体验，否决。

## 后果

- 多副本下总量不是精确全局配额，安全文档与部署文档需说明；运维如需严格配额应在反代配置限流。
- 限流器状态丢失于重启，属于可接受的 DoS 缓解权衡；认证/授权边界仍由数据库事实与凭据校验保证。
- 测试覆盖桶算法、键组成、豁免路径、429 与 `Retry-After`、多副本独立计数及 fail-open（`internal/httpx`、`internal/ratelimit`）。
- 实现注记（#54）：`internal/ratelimit` 以整数刻度令牌桶实现两阶段（60e9 单位/令牌，无浮点误差；`Retry-After` 精确向上取整且 ≥1 秒）、单锁 map + LRU；键为规范客户端 IP 与归一化邮箱/用户 ID/主体 ID 的 SHA-256 哈希（固定长度，不含明文令牌）；公开认证端点以 64 KiB 有界读取 JSON/form `email` 并完整恢复请求体（JSON 与 handler 同样大小写不敏感、重复键后写覆盖；form 取首值），仅标识本身畸形/非 UTF-8/超长时不建账号桶但仍耗 IP（其他字段非法 UTF-8 不跳过合法 email 桶）；`auth=session` 且 `rate_limit=auth` 的凭据端点在认证与 CSRF 后经可选 `httpx.AuthAccountRateLimiter` 补查账号档（用户 ID 哈希），认证档不叠加 API 默认档；桶空闲 10 分钟过期清理、单副本最多 10 万桶、超限 LRU 淘汰并记指标；内部错误经 `RateLimitResult.Err` 由网关记录 WARN 并 fail-open；`server`/`app` 组合根默认注入真实限流器，`WithRateLimiter(nil)`/typed nil 与 `WithGateServices` 中 typed-nil 接口启动 fail-closed，普通 nil `GateServices.RateLimiter` 字段按未提供处理并默认注入；限流拒绝返回对应访问面 429（`RATE_LIMIT_EXCEEDED` + `Retry-After`）且不写审计。

## 来源

- https://www.rfc-editor.org/rfc/rfc6585.html#section-4
- https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after
- https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
