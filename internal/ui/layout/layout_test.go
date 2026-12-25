package layout

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui"
)

func renderShell(t *testing.T, p ShellProps, body templ.Component) string {
	t.Helper()
	ctx := i18n.WithLocale(context.Background(), p.Locale)
	var b bytes.Buffer
	if err := AppShell(p, body).Render(ctx, &b); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	return b.String()
}

func testAssets() ui.Assets {
	return ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart":       "/static/generated/chart-0123456789ab.js",
			"upload":      "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}
}

func TestAppShellNonceLocaleThemeAndCSRF(t *testing.T) {
	p := ShellProps{
		Nonce: "nonce-abc1234567890", Title: "System", Locale: "zh-CN", Theme: ThemeDark,
		CSRF: "csrf-token-1", Assets: testAssets(),
		CurrentPath: "/?q=1",
		Brand: BrandProps{
			SystemName: "My <Containix>", LogoURL: "/files/branding/logo.png",
			Theme: BrandTheme{PrimaryLight: "#123456", PrimaryDark: "#abcdef", RadiusProvided: true, RadiusPX: 8},
		},
		NavSections: []NavSection{{ID: "s", Title: "系统", Items: []NavItem{{ID: "home", Label: "总览", Href: "/", Active: true}}}},
		Breadcrumbs: []BreadcrumbItem{{Label: "首页", Href: "/"}, {Label: "系统"}},
		User:        &UserMenu{DisplayName: "Admin"},
	}
	out := renderShell(t, p, templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		_, err := w.Write([]byte("<h1>主内容</h1>"))
		return err
	}))
	for _, want := range []string{
		"<!doctype html>", `<html lang="zh-CN" data-theme="dark">`,
		`<link rel="stylesheet" href="/static/generated/app-abcdef012345.css">`,
		`<script type="module" src="/static/generated/app-0123456789abcdef.js" nonce="nonce-abc1234567890"></script>`,
		`<style nonce="nonce-abc1234567890">:root {--cx-brand-primary-light: #123456; --cx-brand-primary-dark: #abcdef; --cx-radius-brand: 8px;}</style>`,
		`hx-headers:inherited="{&#34;X-CSRF-Token&#34;:&#34;csrf-token-1&#34;}"`,
		`<a class="cx-skip-link" href="#main">跳转到主内容</a>`,
		`<main id="main" tabindex="-1" class="cx-main">`,
		`aria-current="page"`, `总览`, `跳转到主内容`,
		`id="toast-region"`, `role="status"`, `aria-live="polite"`,
		`name="return_to" value="/?q=1"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}
	// 同一页面不双写 meta csrf-token 与 hx-headers:inherited。
	if strings.Contains(out, `name="csrf-token"`) {
		t.Fatalf("duplicate csrf token delivery: %s", out)
	}
	if strings.Contains(out, "My <Containix>") {
		t.Fatalf("unescaped brand name: %s", out)
	}
	if !strings.Contains(out, "My &lt;Containix&gt;") {
		t.Fatalf("brand name not escaped: %s", out)
	}
}

func TestBrandValidationAndTokenEscaping(t *testing.T) {
	b := ValidateBrand(BrandProps{
		SystemName:    "Brand <script>alert(1)</script>",
		LogoURL:       "https://evil.example/logo.png",
		DefaultLocale: "ZH-cn",
		Theme: BrandTheme{
			PrimaryLight:   "red; background:url(https://evil.example)",
			PrimaryDark:    "#AABBCC",
			RadiusProvided: true,
			RadiusPX:       999,
		},
	})
	if b.LogoURL != "" {
		t.Fatalf("external logo accepted: %q", b.LogoURL)
	}
	if b.DefaultLocale != "zh-CN" {
		t.Fatalf("default locale = %q", b.DefaultLocale)
	}
	// 亮/暗主色必须成对：仅暗色有效时双双回退默认 token，不产生半套主题。
	if b.Theme.PrimaryLight != "" || b.Theme.PrimaryDark != "" {
		t.Fatalf("unpaired brand theme not rejected: %+v", b.Theme)
	}
	if tokens := BrandTokensCSS(b); tokens != "" {
		t.Fatalf("unexpected tokens: %q", tokens)
	}
	pair := BrandProps{Theme: BrandTheme{PrimaryLight: "#123456", PrimaryDark: "#ABCDEF", RadiusProvided: true, RadiusPX: 0}}
	if tokens := BrandTokensCSS(pair); tokens != ":root {--cx-brand-primary-light: #123456; --cx-brand-primary-dark: #abcdef; --cx-radius-brand: 0px;}" {
		t.Fatalf("explicit 0px radius / color pair tokens = %q", tokens)
	}
	if tokens := BrandTokensCSS(BrandProps{}); tokens != "" {
		t.Fatalf("default brand should emit no inline style: %q", tokens)
	}
	runeName := ValidateBrand(BrandProps{SystemName: strings.Repeat("中", 130)})
	if len([]rune(runeName.SystemName)) != 120 {
		t.Fatalf("rune truncation failed: %d", len([]rune(runeName.SystemName)))
	}
	for _, bad := range []string{
		"/files/branding/../secret.png",
		"/files/branding/%2e%2e/secret.png",
		"/files/branding/%252e%252e/secret.png",
		"/files/branding/a/b.png",
		"/files/branding/a.b.png",
		"/files/branding/logo.png?x=1",
		"https://evil.example/logo.png",
		"/static/app.js",
	} {
		if got := SafeBrandLogoURL(bad); got != "" {
			t.Fatalf("unsafe branding logo URL accepted: %q -> %q", bad, got)
		}
	}
	if got := SafeBrandLogoURL("/files/branding/brand-logo.png"); got != "/files/branding/brand-logo.png" {
		t.Fatalf("valid branding logo rejected: %q", got)
	}
}

func TestAuthShellAndLocaleFallback(t *testing.T) {
	p := ShellProps{Nonce: "n1", Locale: "invalid-locale", Theme: ThemeLight, CSRF: "tok"}
	p.Assets = testAssets()
	var b bytes.Buffer
	if err := AuthShell(p, templ.ComponentFunc(func(_ context.Context, w io.Writer) error {
		_, err := w.Write([]byte("<p>login</p>"))
		return err
	})).Render(i18n.WithLocale(context.Background(), "en"), &b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, `<html lang="en" data-theme="light">`) || !strings.Contains(out, "login") {
		t.Fatalf("auth shell wrong: %s", out)
	}
	if HXHeadersJSON("") != "" || !strings.Contains(HXHeadersJSON("tok"), `"X-CSRF-Token":"tok"`) {
		t.Fatal("hx headers JSON wrong")
	}
}

func TestAppShellRejectsMissingOrLegacyAssets(t *testing.T) {
	for _, assets := range []ui.Assets{{}, {JS: "/static/app.js", CSS: "/static/app.css"}, {JS: "https://cdn.example/app.js", CSS: "/static/generated/app-abcdef012345.css"}} {
		p := ShellProps{Nonce: "nonce-abc1234567890", Locale: "en", Theme: ThemeLight, Assets: assets}
		var b bytes.Buffer
		err := AppShell(p, templ.ComponentFunc(func(context.Context, io.Writer) error { return nil })).Render(i18n.WithLocale(context.Background(), "en"), &b)
		if err == nil {
			t.Fatalf("invalid assets accepted %+v: %s", assets, b.String())
		}
	}
}
