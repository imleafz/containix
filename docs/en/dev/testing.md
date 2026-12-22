# Testing

[简体中文](../../zh-CN/dev/testing.md)

| Layer | Command | Notes |
| --- | --- | --- |
| Unit / spec | `mise run test` | Domain rules, authorization matrix, schema helpers |
| Dual dialect | `mise run test` / `mise run db-up` | SQLite temp file DB and PostgreSQL |
| Integration | `mise run test-integration` | Real agent and server processes |
| Critical E2E | `mise run test-e2e` | chromedp against the main workflows only |
| Manual UI | OpenChamber Web | Optional/edge screens; screenshots in `.tmp/` |
| Docs | `mise run docs-check` | Bilingual mirror, links and indexes |
| Gate | `mise run verify` | fmt, lint, tests and docs |

chromedp uses an installed Chrome/Chromium binary; tests skip unless `CONTAINIX_E2E=1`. Optional UI checks are deliberately not part of CI.
