# 人工界面验收清单

[English](../../en/dev/manual-ui-checklist.md)

使用 OpenChamber Web 检查可选或边缘页面；截图放 `.tmp/screenshots/`，不进入 CI。

- #45 基线已用 OpenChamber Web（Chrome 156）与 chromedp（Chrome 159）检查根路径系统/组件示例页：主题与 locale 切换、示例表单 422 交换与焦点、`<hx-partial>` 多区域更新、`HX-Trigger` Toast、原生 `<dialog>`，控制台无错误/CSP 零违规证据见 `.tmp/screenshots/`（不入库）；其余条目继续由 #147–#152 逐项核对。
- #67 审计日志查询页已用 chromedp 真实 Chrome 检查 `/audit-logs`：列表与 `<time datetime>`、htmx 筛选与 422 错误块/焦点/`aria-invalid` 清理、空态、游标分页、详情脱敏与转义、未知 id 404、无 `audit:read` 403 与侧边栏按访问面显隐；控制台无错误、严格 CSP 零违规，截图 `.tmp/screenshots/audit-logs.png`（不入库）；OpenChamber Web 人工复核与跨浏览器抽查仍随 #151/#152 收口。
- #65 个人与团队 API Key 页面已用 OpenChamber Web（Chrome 156，中英双语）检查 `/profile#api-keys` 与 `/admin/teams/{id}`：个人密钥继承提示/权限复选框/一次性明文与复制·隐藏按钮/掩码列表/原生 `<dialog>` 吊销确认，团队密钥按访问面显隐与不可授予项禁用/上限提示；关键流程另由 `e2e/apikeys_pages_test.go` 在 chromedp 真实 Chrome 覆盖（一次性明文、刷新与再进入不残留、422/403/401、非 manager 隐藏、严格 CSP 零违规与零控制台错误，截图 `.tmp/screenshots/apikeys-pages.png`）；跨浏览器抽查仍随 #151/#152 收口。
- #61 授权页面已用真实 Chrome（chromedp）检查 `/admin/teams`、`/admin/teams/{id}`、`/admin/roles`、`/environments/{envId}/access` 与 `/environments/{envId}/objects/{kind}/{objectId}/access`：创建/编辑/删除、成员与最后 owner 409、角色防提权与 `role_in_use`、授权/例外/标签 428/412、对象认领/共享/仅引用与平台专属提示、访问面导航显隐、422 错误汇总聚焦与 ARIA 关联、`<dialog>` 确认；控制台无错误、严格 CSP 零违规，截图 `.tmp/screenshots/authz-*.png`（不入库）；OpenChamber Web 人工复核与跨浏览器抽查仍随 #151/#152 收口。

- #55 认证与个人中心页面已用 OpenChamber Web（Chrome 156）检查 `/register`（首管理员引导）、`/login`（注册成功提示、SSO 占位）、`/profile`（导航个人中心入口、资料/头像/口令/安全与 API Key 占位、登出）与 `/totp`（`FEATURE_DISABLED` 说明），页面文案、标签与错误提示正常；关键 A/B 流程另由 `e2e/auth_pages_test.go` 在 chromedp 真实 Chrome 覆盖并断言零 CSP 违规/零控制台错误（截图 `.tmp/screenshots/auth-pages.png`）。

- #56 管理后台用户列表与详情页面已用 chromedp 真实 Chrome 检查 `/admin/users` 与 `/admin/users/{id}`：列表筛选/分页/空态、创建对话框与 422/409、详情 ETag 412 冲突提示与刷新、编辑/启停/重置密码/角色分配与最后管理员 409/TOTP 解绑/删除确认、只读角色显隐与直写 403；控制台无错误、严格 CSP 零违规，截图 `.tmp/screenshots/admin-users-flow.png`（不入库）；已用 OpenChamber Web 检查 `/admin/users` 与 `/admin/users/{id}`（依据截图补齐宽表格横向滚动样式避免窄屏竖排），截图存 `.openchamber/screenshots/`（不入库）；跨浏览器抽查仍随 #152 收口。

- 登录、登出、会话过期与 CSRF 表单
- 导航、语言切换、主题与白标
- 列表：筛选、分页、列配置、空态与错误态（含未知与已知 0 的区分）
- 表单：校验片段、确认操作、重复提交、版本冲突提示
- SSE 更新与活动进度、刷新恢复、`reset`/脏表单提示
- 终端、YAML 编辑器、文件上传下载等交互岛；严格 CSP 下控制台无错误/无 CSP 违规
- 桌面、平板、手机宽度下的布局
- 控制台错误与失效链接
- 键盘可达、可见且未被遮挡的焦点、模态焦点返回、422 错误汇总聚焦与 ARIA 关联、`aria-live` 播报、减少动效、对比度
- 语言/主题/白标：`en`/`zh-CN` 切换、无 locale 前缀 URL、system/light/dark、Logo/登录背景坏图回退、登录文案回退链
- 浏览器矩阵抽查：Chrome/Chromium（CI 与 OpenChamber Web 主检）、Firefox、Safari 当前稳定版；记录版本与结论（截图/日志放 `.tmp/`，不入库）
