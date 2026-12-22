# Tooling and Official Sources

[简体中文](../../zh-CN/dev/tooling.md)

Before changing a dependency, framework API, configuration or action, consult the official source and record the version in the ADR or PR.

| Area | Official source | Pinned version |
| --- | --- | --- |
| Go toolchain | https://go.dev/doc/go1.27 | 1.27.5 |
| mise | https://mise.jdx.dev | 2026.x |
| htmx 4 | https://four.htmx.org/docs | 4.0.2 |
| templ | https://templ.guide | 0.3.1118 |
| Tailwind CSS | https://tailwindcss.com/docs | 4.3.5 |
| chromedp | https://pkg.go.dev/github.com/chromedp/chromedp | 0.24.8 |
| OpenAPI | https://spec.openapis.org/oas/latest.html | 3.2.1 |
| GitHub Actions | https://docs.github.com/actions | see `renovate.json` |

Locally, if a personal global mise config adds extra tools, set `MISE_IGNORED_CONFIG_PATHS="$HOME/.config/mise"` before `mise install --locked`; CI runners have no such config.

Context7 was unavailable in this environment, so library API details must still be checked against the official sources above before coding.
