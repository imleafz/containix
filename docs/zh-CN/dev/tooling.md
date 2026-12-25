# 工具链与官方来源

[English](../../en/dev/tooling.md)

修改依赖、框架 API、配置或 Actions 前，先查官方来源，并在 ADR 或 PR 中记录版本。

| 领域 | 官方来源 | 锁定版本 |
| --- | --- | --- |
| Go 工具链 | https://go.dev/doc/go1.27 | 1.27.5 |
| mise | https://mise.jdx.dev | 2026.x |
| htmx 4 | https://four.htmx.org/docs | 4.0.2 |
| templ | https://templ.guide | 0.3.1118 |
| Tailwind CSS | https://tailwindcss.com/docs | 4.3.5 |
| esbuild | https://esbuild.github.io/api/ | 0.28.2 |
| CodeMirror | https://codemirror.net/docs/ | 6.0.2 |
| xterm.js | https://xtermjs.org/ | 6.0.0 |
| WCAG | https://www.w3.org/TR/WCAG22/ | 2.2（AA 目标） |
| chromedp | https://pkg.go.dev/github.com/chromedp/chromedp | 0.24.8 |
| OpenAPI | https://spec.openapis.org/oas/latest.html | 3.2.1 |
| GitHub Actions | https://docs.github.com/actions | 见下文锁定版本 |
| govulncheck | https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck | 1.1.4 |
| Helm CLI（服务端镜像内置） | https://helm.sh/docs/helm/helm/ · https://github.com/helm/helm/releases/tag/v4.3.3 | 4.3.3 |
| Trivy CLI（服务端镜像内置） | https://github.com/aquasecurity/trivy/releases/tag/v0.77.0 · https://github.com/aquasecurity/trivy/tree/v0.77.0/docs/guide | 0.77.0 |
| PostgreSQL（CI/开发/恢复基线） | https://www.postgresql.org/docs/18/ | 18.x（`postgres:18-alpine`） |
| Kubernetes 探针语义 | https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/ | 2026-12-25 查阅 |
| Prometheus 暴露格式/命名 | https://prometheus.io/docs/instrumenting/exposition_formats/ · https://prometheus.io/docs/practices/naming/ | text 0.0.4；2026-12-25 查阅 |
| SQLite 在线备份/WAL | https://www.sqlite.org/backup.html · https://www.sqlite.org/wal.html | 2026-12-25 查阅 |

## GitHub Actions 锁定版本

版本于 2026-12-25 通过各 Action 官方仓库的最新稳定 release 与 `action.yml` 核对：

| Action | 版本 | 来源 |
| --- | --- | --- |
| `actions/checkout` | `v7.0.1` | https://github.com/actions/checkout/releases/tag/v7.0.1 |
| `actions/cache` | `v6.1.0` | https://github.com/actions/cache/releases/tag/v6.1.0 |
| `actions/upload-artifact` | `v7.0.2` | https://github.com/actions/upload-artifact/releases/tag/v7.0.2 |
| `actions/download-artifact` | `v8.0.2` | https://github.com/actions/download-artifact/releases/tag/v8.0.2 |
| `jdx/mise-action` | `v5.7.0` | https://github.com/jdx/mise-action/releases/tag/v5.7.0 |
| `docker/setup-buildx-action` | `v4.4.1` | https://github.com/docker/setup-buildx-action/releases/tag/v4.4.1 |
| `docker/login-action` | `v4.8.0` | https://github.com/docker/login-action/releases/tag/v4.8.0 |
| `docker/build-push-action` | `v7.4.0` | https://github.com/docker/build-push-action/releases/tag/v7.4.0 |

mise 在 GitHub Actions 的官方用法（`jdx/mise-action` 与按 `mise.lock` 键控下载缓存）见 https://mise.jdx.dev/continuous-integration.html。govulncheck 版本见 https://github.com/golang/vuln/releases/tag/v1.1.4。

本机若存在个人全局 mise 配置并引入额外工具，可在 `mise install --locked` 前设置 `MISE_IGNORED_CONFIG_PATHS="$HOME/.config/mise"`；CI runner 没有该配置。

Tailwind CSS 4 的官方浏览器兼容基线（Chrome 111、Safari 16.4、Firefox 128）见 https://tailwindcss.com/docs/compatibility；htmx/templ/Tailwind/esbuild 的已验证行为、CSP 约束与浏览器矩阵见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](../adr/0020-web-ui-engineering-conventions.md)（草案，待评审）。

当前环境无法使用 Context7，因此编码前仍须以上述官方来源核对库的 API 细节。
