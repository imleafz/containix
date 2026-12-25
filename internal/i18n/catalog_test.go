package i18n

import (
	"context"
	"strings"
	"testing"
)

func TestEmbeddedCatalogsBilingualParity(t *testing.T) {
	if err := ValidateEmbeddedCatalogs(); err != nil {
		t.Fatalf("catalog parity failed: %v", err)
	}
	cats, err := EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	if len(cats) != 2 || len(cats["en"]) < 50 || len(cats["zh-CN"]) != len(cats["en"]) {
		t.Fatalf("unexpected catalog sizes: en=%d zh-CN=%d", len(cats["en"]), len(cats["zh-CN"]))
	}
}

func TestParseCatalogRejectsInvalidInput(t *testing.T) {
	cases := map[string]string{
		"duplicate":     `{"a.b": "one", "a.b": "two"}`,
		"empty":         `{"a.b": "  "}`,
		"non-string":    `{"a.b": 1}`,
		"bad key":       `{"A.b": "x"}`,
		"top-level key": `{"ab": "x"}`,
		"numeric place": `{"a.b": "hello {1x}"}`,
		"not object":    `["a"]`,
		"trailing":      `{"a.b": "x"} {"c.d": "y"}`,
		"unclosed":      `{"a.b": "hello {name"}`,
		"bad braces":    `{"a.b": "hello {a-b}"}`,
		"empty braces":  `{"a.b": "hello {}"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCatalog([]byte(raw)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestNormalizeAndAcceptLanguage(t *testing.T) {
	for input, want := range map[string]string{
		"zh-cn": "zh-CN", "ZH-HANS-CN": "zh-CN", "zh": "zh-CN", "zh-HK": "zh-CN",
		"en-US": "en", "EN": "en", "en-AU": "en",
	} {
		got, ok := NormalizeLocale(input)
		if !ok || got != want {
			t.Fatalf("NormalizeLocale(%q) = %q,%v, want %q", input, got, ok, want)
		}
	}
	if _, ok := NormalizeLocale("fr-FR"); ok {
		t.Fatal("unsupported locale accepted")
	}
	cases := []struct {
		header string
		want   string
		ok     bool
	}{
		{"fr-FR, zh;q=0.8, en;q=0.5", "zh-CN", true},
		{"fr-FR;q=1, en;q=0", "", false},
		{"en-US;q=0.3, zh-CN;q=0.9", "zh-CN", true},
		{"garbage, *;q=1", "", false},
	}
	for _, tc := range cases {
		got, ok := ParseAcceptLanguage(tc.header)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("ParseAcceptLanguage(%q) = %q,%v, want %q,%v", tc.header, got, ok, tc.want, tc.ok)
		}
	}
}

func TestTFallbackAndMissingKeyReport(t *testing.T) {
	if got := TFor("zh-CN", "common.save"); got != "保存" {
		t.Fatalf("zh-CN save = %q", got)
	}
	if got := TFor("en", "common.save"); got != "Save" {
		t.Fatalf("en save = %q", got)
	}
	if got := TFor("zh-CN", "system.demo_success", Vars{"name": "Alice <script>"}); got != "你好，Alice <script>！" {
		t.Fatalf("substitution = %q", got)
	}
	var missing []string
	ctx := WithMissingReporter(WithLocale(context.Background(), "zh-CN"), func(locale, key string) {
		missing = append(missing, locale+":"+key)
	})
	if got := T(ctx, "nonexistent.key"); got != "nonexistent.key" {
		t.Fatalf("missing key fallback = %q", got)
	}
	if len(missing) != 1 || missing[0] != "zh-CN:nonexistent.key" {
		t.Fatalf("missing report = %v", missing)
	}
	// 缺失 locale 目录键时回退到 en 并上报（白盒替换缓存目录并恢复）。
	cats, _ := EmbeddedCatalogs()
	original := catalogs
	delete(cats["zh-CN"], "common.save")
	catalogs = cats
	t.Cleanup(func() { catalogs = original })
	if got := T(ctx, "common.save"); got != "Save" {
		t.Fatalf("en fallback = %q", got)
	}
	if len(missing) != 2 || missing[1] != "zh-CN:common.save" {
		t.Fatalf("fallback report = %v", missing)
	}
	if !strings.Contains(T(ctx, "system.demo_success", Vars{"name": "Bob"}), "Bob") {
		t.Fatal("placeholder substitution failed")
	}
}
