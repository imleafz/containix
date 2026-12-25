# Manual UI Checklist

[简体中文](../../zh-CN/dev/manual-ui-checklist.md)

Use OpenChamber Web for optional or edge screens. Keep screenshots in `.tmp/screenshots/`; do not add them to CI.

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
