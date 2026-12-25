package httpx

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseBearerToken(t *testing.T) {
	cases := []struct {
		name    string
		headers []string
		want    string
		ok      bool
	}{
		{"standard", []string{"Bearer abc.DEF-123_x"}, "abc.DEF-123_x", true},
		{"lowercase scheme", []string{"bearer abc"}, "abc", true},
		{"mixed/uppercase scheme", []string{"BEARER abc"}, "abc", true},
		{"missing", nil, "", false},
		{"empty header", []string{""}, "", false},
		{"no token", []string{"Bearer "}, "", false},
		{"no space", []string{"Bearer"}, "", false},
		{"double space", []string{"Bearer  abc"}, "", false},
		{"tab separator", []string{"Bearer\tabc"}, "", false},
		{"basic scheme", []string{"Basic abc"}, "", false},
		{"prefix only scheme", []string{"Bearerabc"}, "", false},
		{"leading space", []string{" Bearer abc"}, "", false},
		{"duplicate headers", []string{"Bearer abc", "Bearer abc"}, "", false},
		{"token with tab", []string{"Bearer a\tb"}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			for _, h := range tc.headers {
				req.Header.Add("Authorization", h)
			}
			got, ok := ParseBearerToken(req)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("ParseBearerToken = %q,%v want %q,%v", got, ok, tc.want, tc.ok)
			}
		})
	}
	if _, ok := ParseBearerToken(nil); ok {
		t.Fatal("nil request must fail")
	}
	// 非 Authorization 头不影响解析。
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.Header.Set("Authorization", "bearer token123")
	req.Header.Set("X-API-Key", "ignored")
	if got, ok := ParseBearerToken(req); !ok || got != "token123" {
		t.Fatalf("bearer with extra header = %q,%v", got, ok)
	}
}

func TestTokenFormatValidators(t *testing.T) {
	canonicalTail := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if len(canonicalTail) != 43 {
		t.Fatalf("canonical tail len = %d", len(canonicalTail))
	}
	// 非零 32 字节的 canonical 尾段同样合法。
	nonzeroTail := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if len(nonzeroTail) != 43 {
		t.Fatalf("nonzero canonical tail len = %d", len(nonzeroTail))
	}
	api := "cnx_" + canonicalTail
	session := "cnxs_" + canonicalTail
	cnxn := "cnxn_" + nonzeroTail
	cnxt := "cnxt_" + canonicalTail
	if !IsValidAPIKeyToken(api) || !IsValidAPIKeyToken("cnx_"+nonzeroTail) {
		t.Fatal("valid API key rejected")
	}
	if !IsValidSessionToken(session) {
		t.Fatal("valid session token rejected")
	}
	if !IsValidMachineToken(cnxn) || !IsValidMachineToken(cnxt) {
		t.Fatal("valid machine token rejected")
	}
	// 非 canonical 尾段（末字符含非零填充位）不算格式合法，避免进入逐次失败审计。
	nonCanonicalTail := canonicalTail[:42] + "B" // 全零 32 字节的末字符应为 A；B 带非零 pad bits
	nonCanonicalASCII := strings.Repeat("a", 43)
	if IsValidAPIKeyToken("cnx_" + nonCanonicalTail) {
		t.Fatal("non-canonical base64url tail (B) accepted")
	}
	if IsValidAPIKeyToken("cnx_" + nonCanonicalASCII) {
		t.Fatal("non-canonical base64url tail (all a) accepted")
	}
	if IsValidSessionToken("cnxs_"+nonCanonicalTail) || IsValidMachineToken("cnxn_"+nonCanonicalASCII) {
		t.Fatal("non-canonical token accepted for session/machine")
	}
	for _, bad := range []string{
		"", "cnx_", "cnx_" + canonicalTail[:42], "cnx_" + canonicalTail + "a",
		"cnxs_" + canonicalTail, "cnx_" + canonicalTail[:42] + "=", "cnx_" + canonicalTail[:42] + "+",
		"cnx_" + canonicalTail[:42] + "/", "cnx_" + canonicalTail[:42] + "!",
		"cnx_" + canonicalTail + "\n",
	} {
		if IsValidAPIKeyToken(bad) {
			t.Errorf("invalid API key %q accepted", bad)
		}
	}
	if IsValidSessionToken("cnx_"+canonicalTail) || IsValidMachineToken("cnxt_"+canonicalTail[:42]) {
		t.Fatal("prefix/length crossing accepted")
	}
}

func TestSingleHeaderNonEmpty(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	if _, ok := SingleHeaderNonEmpty(req, internalTokenHeader); ok {
		t.Fatal("missing header should be false")
	}
	req.Header.Set(internalTokenHeader, "  ")
	if _, ok := SingleHeaderNonEmpty(req, internalTokenHeader); ok {
		t.Fatal("blank header should be false")
	}
	req.Header.Set(internalTokenHeader, "token-value")
	if got, ok := SingleHeaderNonEmpty(req, internalTokenHeader); !ok || got != "token-value" {
		t.Fatalf("single header = %q,%v", got, ok)
	}
	req.Header.Add(internalTokenHeader, "other")
	if _, ok := SingleHeaderNonEmpty(req, internalTokenHeader); ok {
		t.Fatal("duplicate header should be false")
	}
}
