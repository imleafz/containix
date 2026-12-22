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
| chromedp | https://pkg.go.dev/github.com/chromedp/chromedp | 0.24.8 |
| OpenAPI | https://spec.openapis.org/oas/latest.html | 3.2.1 |
| GitHub Actions | https://docs.github.com/actions | 见 `renovate.json` |

本机若存在个人全局 mise 配置并引入额外工具，可在 `mise install --locked` 前设置 `MISE_IGNORED_CONFIG_PATHS="$HOME/.config/mise"`；CI runner 没有该配置。

当前环境无法使用 Context7，因此编码前仍须以上述官方来源核对库的 API 细节。
