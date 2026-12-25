package httpx

import (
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
	tail := strings.Repeat("aZ09-_", 8)[:43]
	if len(tail) != 43 {
		t.Fatalf("test fixture len = %d", len(tail))
	}
	api := "cnx_" + tail
	session := "cnxs_" + tail
	cnxn := "cnxn_" + tail
	cnxt := "cnxt_" + tail
	if !IsValidAPIKeyToken(api) {
		t.Fatal("valid API key rejected")
	}
	if !IsValidSessionToken(session) {
		t.Fatal("valid session token rejected")
	}
	if !IsValidMachineToken(cnxn) || !IsValidMachineToken(cnxt) {
		t.Fatal("valid machine token rejected")
	}
	for _, bad := range []string{
		"", "cnx_", "cnx_" + tail[:42], "cnx_" + tail + "a",
		"cnxs_" + tail, "cnx_" + tail[:42] + "=", "cnx_" + tail[:42] + "+",
		"cnx_" + tail[:42] + "/", "cnx_" + strings.Repeat("a", 42) + "!",
	} {
		if IsValidAPIKeyToken(bad) {
			t.Errorf("invalid API key %q accepted", bad)
		}
	}
	if IsValidSessionToken("cnx_"+tail) || IsValidMachineToken("cnxt_"+tail[:42]) {
		t.Fatal("prefix/length crossing accepted")
	}
	if IsValidAPIKeyToken("cnx_" + strings.Repeat("a", 43) + "\n") {
		t.Fatal("token with control char accepted")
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
