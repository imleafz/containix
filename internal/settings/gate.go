package settings

import "github.com/imleafz/containix/internal/httpx"

// Service 实现 httpx.ModuleGate；组合根/测试将 *Service 注入
// httpx.GateServices.ModuleGate 或 server.WithSettingsService（默认自动注入门控）。
// 网关在阶段一限流与认证之前调用 Enabled：关闭、读取失败、行缺失或未知模块
// 均返回与未注册路由一致的 404 NOT_FOUND（防枚举、fail-closed）。
var _ httpx.ModuleGate = (*Service)(nil)
