# 人工界面验收清单

[English](../../en/dev/manual-ui-checklist.md)

使用 OpenChamber Web 检查可选或边缘页面；截图放 `.tmp/screenshots/`，不进入 CI。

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
