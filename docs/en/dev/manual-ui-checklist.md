# Manual UI Checklist

[简体中文](../../zh-CN/dev/manual-ui-checklist.md)

Use OpenChamber Web for optional or edge screens. Keep screenshots in `.tmp/screenshots/`; do not add them to CI.

- #45 baseline checked via OpenChamber Web (Chrome 156) and chromedp (Chrome 159) on the root system/component gallery page: theme and locale switching, demo form 422 swap and focus, `<hx-partial>` multi-region updates, `HX-Trigger` toast, and native `<dialog>`, with no console errors and zero CSP violations (evidence in `.tmp/screenshots/`, not committed). Remaining items continue in #147–#152.
- #67 audit log query page checked with real Chrome via chromedp on `/audit-logs`: list and `<time datetime>`, htmx filtering and 422 error-block/focus/`aria-invalid` cleanup, empty state, cursor pagination, detail redaction/escaping, unknown-ID 404, forbidden 403 without `audit:read` and access-surface-driven sidebar visibility; no console errors and zero strict-CSP violations, screenshot `.tmp/screenshots/audit-logs.png` (not committed); OpenChamber Web manual review and cross-browser spot checks remain with #151/#152.
- #65 personal and team API Key pages checked via OpenChamber Web (Chrome 156, en/zh-CN) on `/profile#api-keys` and `/admin/teams/{id}`: personal inheritance hint, permission checkboxes, one-time plaintext with copy/dismiss buttons, masked list, native `<dialog>` revoke confirmation, and team visibility/ceiling hints with ungrantable actions disabled; key flows are additionally covered by `e2e/apikeys_pages_test.go` in real Chrome (one-time plaintext, no residue on reload/re-entry, 422/403/401, non-manager hidden, zero strict-CSP violations and zero console errors, screenshot `.tmp/screenshots/apikeys-pages.png`); cross-browser spot checks remain with #151/#152.
- #61 authorization pages checked with real Chrome via chromedp on `/admin/teams`, `/admin/teams/{id}`, `/admin/roles`, `/environments/{envId}/access` and `/environments/{envId}/objects/{kind}/{objectId}/access`: create/edit/delete, members and last-owner 409, role anti-escalation and `role_in_use`, grants/exceptions/tags 428/412, object claim/share/reference-only and platform-only notices, access-surface navigation visibility, 422 error-summary focus and ARIA association, and `<dialog>` confirmations; no console errors and zero strict-CSP violations, screenshots `.tmp/screenshots/authz-*.png` (not committed); OpenChamber Web manual review and cross-browser spot checks remain with #151/#152.

- #55 authentication and profile pages checked via OpenChamber Web (Chrome 156) on `/register` (first-admin bootstrap), `/login` (post-registration notice, SSO placeholder), `/profile` (profile nav entry, profile/avatar/password/security/API Keys placeholder, logout) and `/totp` (`FEATURE_DISABLED` explanation), with correct copy, labels and error hints; key A/B flows are additionally covered by `e2e/auth_pages_test.go` in real Chrome with zero CSP violations and zero console errors (screenshot `.tmp/screenshots/auth-pages.png`).

- #56 admin user list and detail pages checked with real Chrome via chromedp on `/admin/users` and `/admin/users/{id}`: list filtering/pagination/empty state, create dialog with 422/409, detail ETag 412 conflict notice and refresh, edit/enable-disable/password reset/role assignment with last-platform-admin 409/TOTP unbind/delete confirmation, read-only visibility and direct-write 403; no console errors and zero strict-CSP violations, screenshot `.tmp/screenshots/admin-users-flow.png` (not committed); OpenChamber Web checked `/admin/users` and `/admin/users/{id}` (wide-table horizontal scrolling added after screenshot review), screenshots in `.openchamber/screenshots/` (not committed); cross-browser spot checks remain with #152.

- Login, logout, session expiry and CSRF-protected forms
- Navigation, locale switch, theme and white-label branding
- List tables: filters, pagination, column state, empty and error states (including unknown vs known 0)
- Forms: validation fragments, confirmations, duplicate submissions, version-conflict prompts
- SSE updates and activity progress; refresh recovery; `reset`/dirty-form prompts
- Terminal, YAML editor, file upload and download islands; no console errors or CSP violations under strict CSP
- Responsive layout at desktop, tablet and mobile widths
- Console errors and broken links
- Keyboard reach, visible unobscured focus, modal focus return, 422 error-summary focus and ARIA association, `aria-live` announcements, reduced motion, contrast
- Locale/theme/white-label: `en`/`zh-CN` switch, no-locale-prefix URLs, system/light/dark, Logo/login background broken-image fallback, login copy fallback chain
- Browser-matrix spot checks: Chrome/Chromium (CI and OpenChamber Web primary), current stable Firefox and Safari; record versions and results (screenshots/logs in `.tmp/`, not committed)
