package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateKeyringFileStrict(t *testing.T) {
	mat := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	valid := func(keys string) string {
		return fmt.Sprintf(`{"version":1,"keys":[%s]}`, keys)
	}
	envKey := func(id, purpose, alg, state, material string) string {
		matField := ""
		if material != "" {
			matField = fmt.Sprintf(`,"material":%q`, material)
		}
		return fmt.Sprintf(`{"id":%q,"purpose":%q,"alg":%q,"state":%q,"created_at":"2026-01-01T00:00:00Z"%s}`,
			id, purpose, alg, state, matField)
	}
	cursor := envKey("cursor-p", "cursor", "hmac-sha256", "primary", mat)
	envPrimary := envKey("env-p", "envelope", "aes-256-gcm", "primary", mat)
	envSecondary := envKey("env-s", "envelope", "aes-256-gcm", "secondary", mat)
	retired := envKey("env-r", "envelope", "aes-256-gcm", "retired", "")

	cases := []struct {
		name    string
		content string
		wantOK  bool
	}{
		{"valid with cursor primary", valid(strings.Join([]string{envPrimary, cursor, envSecondary, retired}, ",")), true},
		{"no cursor primary entry", valid(strings.Join([]string{envPrimary, retired}, ",")), true},
		{"duplicate field", `{"version":1,"version":1,"keys":[]}`, false},
		{"unknown field", `{"version":1,"extra":1,"keys":[]}`, false},
		{"null field", `{"version":1,"keys":null}`, false},
		{"trailing content", valid(envPrimary) + " {}", false},
		{"wrong version", fmt.Sprintf(`{"version":2,"keys":[%s]}`, cursor), false},
		{"empty keys", `{"version":1,"keys":[]}`, false},
		{"duplicate id", valid(strings.Join([]string{cursor, cursor}, ",")), false},
		{"unknown purpose", valid(envKey("k", "other", "hmac-sha256", "primary", mat)), false},
		{"unknown state", valid(envKey("k", "cursor", "hmac-sha256", "active", mat)), false},
		{"wrong alg for purpose", valid(envKey("k", "cursor", "aes-256-gcm", "primary", mat)), false},
		{"unsupported algorithm", valid(envKey("k", "envelope", "sm4-gcm", "primary", mat)), false},
		{"two primaries per purpose", valid(strings.Join([]string{cursor, envKey("cursor-2", "cursor", "hmac-sha256", "primary", mat)}, ",")), false},
		{"purpose with secondary but no primary", valid(envKey("env-s", "envelope", "aes-256-gcm", "secondary", mat)), false},
		{"retired with empty material field", valid(`{"id":"env-r","purpose":"envelope","alg":"aes-256-gcm","state":"retired","material":"","created_at":"2026-01-01T00:00:00Z"}`), false},
		{"not_after before created_at", valid(fmt.Sprintf(`{"id":"cursor-p","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":%q,"created_at":"2026-02-02T00:00:00Z","not_after":"2026-01-01T00:00:00Z"}`, mat)), false},
		{"not_after equal created_at", valid(fmt.Sprintf(`{"id":"cursor-p","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":%q,"created_at":"2026-01-01T00:00:00Z","not_after":"2026-01-01T00:00:00Z"}`, mat)), false},
		{"not_after later than created_at", valid(fmt.Sprintf(`{"id":"cursor-p","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":%q,"created_at":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}`, mat)), true},
		{"retired with material", valid(envKey("k", "envelope", "aes-256-gcm", "retired", mat)), false},
		{"primary without material", valid(envKey("k", "cursor", "hmac-sha256", "primary", "")), false},
		{"bad material encoding", valid(envKey("k", "cursor", "hmac-sha256", "primary", "not-base64!")), false},
		{"short material", valid(envKey("k", "cursor", "hmac-sha256", "primary", base64.RawURLEncoding.EncodeToString(make([]byte, 8)))), false},
		{"bad created_at", fmt.Sprintf(`{"version":1,"keys":[{"id":"k","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":%q,"created_at":"2026-01-01"}]}`, mat), false},
		{"non UTC created_at", fmt.Sprintf(`{"version":1,"keys":[{"id":"k","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":%q,"created_at":"2026-01-01T08:00:00+08:00"}]}`, mat), false},
		{"oversized", `{"version":1,"pad":"` + strings.Repeat("x", 256<<10+1) + `","keys":[]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "keyring.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			cursorPrimary, err := validateKeyringFile(path)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("expected valid keyring, got %v", err)
				}
				if tc.name == "valid with cursor primary" && !cursorPrimary {
					t.Fatal("expected cursor primary")
				}
				if tc.name == "no cursor primary entry" && cursorPrimary {
					t.Fatal("expected no cursor primary")
				}
			} else {
				if err == nil {
					t.Fatal("expected validation failure")
				}
				if !strings.Contains(err.Error(), "CONTAINIX_KEYRING_FILE") {
					t.Fatalf("unexpected error: %v", err)
				}
				if strings.Contains(err.Error(), mat) {
					t.Fatalf("key material leaked in error: %v", err)
				}
			}
		})
	}
}

func TestValidateKeyringFileMissingOrNonRegular(t *testing.T) {
	if _, err := validateKeyringFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := validateKeyringFile(t.TempDir()); err == nil {
		t.Fatal("expected error for directory")
	}
}
