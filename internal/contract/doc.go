// Package contract 是 /api/v1 OpenAPI 3.2.1 契约的唯一 Go 事实源（API 契约 §7.1）。
//
// 本包只依赖 Go 标准库与 internal/core、internal/httpx：
//   - 定义响应外壳、错误模型、分页/批量/公共组件的 Schema；
//   - 提供 reflect + 显式约束的 DTO 注册；
//   - 持有路由契约描述符（OperationDescriptor）与注册表，供 tools/openapigen
//     生成确定性 docs/openapi/openapi-v1.json、供 tools/openapicheck 校验漂移与一致性；
//   - 提供不依赖网络/外部库的最小响应校验器与 handler 依赖边界检查。
//
// 下游新增 API/SSE/WS/machine 路由时，须在 route owner 包内调用 MustRegister
// 注册对应描述符，并经由 server.RegisterAPIRoutes 注册 RouteMeta；缺少任一侧的
// 条目都会使 openapi-check 失败（fail-closed）。
package contract
