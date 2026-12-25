package httpx

import (
	"net/http"
	"strings"
	"testing"
)

func TestRedactionHelpers(t *testing.T) {
	if !IsSensitiveKey("Authorization") || !IsSensitiveKey("X-CSRF-Token") || !IsSensitiveKey("token") ||
		!IsSensitiveKey("code") || !IsSensitiveKey("email") || !IsSensitiveKey("stacks.git_auth") ||
		!IsSensitiveKey("client_secret") || !IsSensitiveKey("CONTAINIX_METRICS_TOKEN") {
		t.Fatal("expected sensitive keys to be detected")
	}
	if IsSensitiveKey("method") || IsSensitiveKey("route") || IsSensitiveKey("cursor_display") {
		t.Fatal("non-sensitive keys misclassified")
	}
	if !IsSensitiveHeader("Cookie") || !IsSensitiveHeader("X-Containix-Internal-Token") || !IsSensitiveHeader("Proxy-Authorization") {
		t.Fatal("expected sensitive headers to be detected")
	}

	query := RedactQuery("token=abc123&email=user@example.com&page=2&code=xyz&cursor=cur")
	for _, forbidden := range []string{"abc123", "user@example.com", "xyz", "cursor=cur"} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("query leaked %q: %s", forbidden, query)
		}
	}
	if !strings.Contains(query, "page=2") || strings.Count(query, Redacted) != 4 {
		t.Fatalf("unexpected redacted query: %s", query)
	}

	headers := RedactHeaders(http.Header{
		"Authorization": {"Bearer topsecret"},
		"Cookie":        {"session=secret"},
		"User-Agent":    {"agent user@example.com"},
		"X-Trace":       {"safe"},
	})
	if headers["Authorization"] != Redacted || headers["Cookie"] != Redacted {
		t.Fatalf("sensitive headers not redacted: %+v", headers)
	}
	if strings.Contains(headers["User-Agent"], "user@example.com") {
		t.Fatalf("PII not redacted in header: %q", headers["User-Agent"])
	}
	if headers["X-Trace"] != "safe" {
		t.Fatalf("non-sensitive header mangled: %q", headers["X-Trace"])
	}

	raw := "line1\r\nline2\x00\tline3 customer@example.com Bearer abcdefgh12345678 cnxn_abcdefghijklmnopqrstuvwxyz\n"
	sanitized := SanitizeText(raw, 512)
	for _, bad := range []string{"\r", "\n", "\x00", "\t", "customer@example.com", "abcdefgh12345678", "cnxn_abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(sanitized, bad) {
			t.Fatalf("sanitized text still contains %q: %q", bad, sanitized)
		}
	}
	if !strings.Contains(sanitized, "line1") || !strings.Contains(sanitized, "line2") {
		t.Fatalf("sanitize removed content: %q", sanitized)
	}

	truncated := SanitizeText("你好世界", 4)
	if len(truncated) > 4 || !strings.HasPrefix("你好世界", truncated) {
		t.Fatalf("UTF-8-aware truncation broken: %q (%d bytes)", truncated, len(truncated))
	}
	if strings.ContainsRune(SanitizeText("bad\xffutf8", 100), '\ufffd') == false {
		t.Fatal("invalid UTF-8 should be replaced")
	}
}
