// Package audit 实现审计写入契约、按副本哈希链、脱敏与 AUD-01 查询服务。
//
// # 事实源与边界
//
// 事件名与资源类型枚举按安全基线（§4 API Key 审计事件清单、§5.1/§5.6）、
// 功能-页面-API 矩阵（AUD-01）、ADR 0013 与数据模型（audit_chains/audit_logs）固化。
// 写入与业务变更同事务（AppendTx，失败返回错误由调用方回滚）；独立安全事件同步写入
// （Record/Sink，失败向上返回使网关 fail-closed 返回 503，不得静默成功）。
// 不修改 schema；请求 IP、路由与原因等上下文存于脱敏后的 details JSON。
package audit
