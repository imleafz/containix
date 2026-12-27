package storage

import (
	"errors"
	"strings"
	"testing"
)

func TestGenerateAndParseObjectKey(t *testing.T) {
	cases := []struct {
		kind Kind
		ext  string
	}{
		{KindAvatar, "png"},
		{KindAvatar, "jpg"},
		{KindBranding, "png"},
		{KindBranding, "jpg"},
		{KindLoginBackground, "png"},
		{KindLoginBackground, "jpg"},
		{KindAuditExport, "csv"},
		{KindAuditExport, "json"},
		{KindAuditExport, "ndjson"},
	}
	seen := make(map[string]bool)
	for _, tc := range cases {
		key, err := GenerateObjectKey(tc.kind, tc.ext)
		if err != nil {
			t.Fatalf("GenerateObjectKey(%s, %s): %v", tc.kind, tc.ext, err)
		}
		if seen[key] {
			t.Fatalf("duplicate generated key %q", key)
		}
		seen[key] = true
		parsed, err := ParseObjectKey(key)
		if err != nil {
			t.Fatalf("ParseObjectKey(%q): %v", key, err)
		}
		if parsed.Kind != tc.kind || parsed.Key != key || parsed.Extension != tc.ext {
			t.Fatalf("parsed = %+v", parsed)
		}
		if parsed.Name != strings.TrimPrefix(key, string(tc.kind)+"/") {
			t.Fatalf("name = %q", parsed.Name)
		}
		if err := ValidateObjectName(tc.kind, parsed.Name); err != nil {
			t.Fatalf("ValidateObjectName(%s): %v", parsed.Name, err)
		}
		gotKind, err := ValidateObjectKey(key)
		if err != nil || gotKind != tc.kind {
			t.Fatalf("ValidateObjectKey(%q) = %s, %v", key, gotKind, err)
		}
	}
}

func TestGenerateObjectKeyRejectsUnsupported(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		ext  string
	}{
		{"unknown", "png"},
		{"", "png"},
		{KindAvatar, "gif"},
		{KindAvatar, "PNG"},
		{KindAvatar, ".png"},
		{KindBranding, "csv"},
		{KindAuditExport, "png"},
		{KindLoginBackground, "webp"},
	} {
		if _, err := GenerateObjectKey(tc.kind, tc.ext); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("GenerateObjectKey(%q, %q) = %v, want ErrInvalidKey", tc.kind, tc.ext, err)
		}
	}
}

func TestParseObjectKeyRejectsUnsafeAndMalformed(t *testing.T) {
	const validUUID = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"
	unsafe := []string{
		"",
		"../avatars/" + validUUID + ".png",
		"/avatars/" + validUUID + ".png",
		"avatars/../avatars/" + validUUID + ".png",
		"avatars/./" + validUUID + ".png",
		"avatars//" + validUUID + ".png",
		"avatars/" + validUUID + ".png/",
		`avatars\` + validUUID + ".png",
		"avatars/\x00" + validUUID + ".png",
		"avatars/" + validUUID + ".png\n",
		"avatars/" + validUUID + "\x7f.png",
		"avatars/" + validUUID + "/x.png",
		strings.Repeat("a", 300),
	}
	for _, key := range unsafe {
		if _, err := ParseObjectKey(key); !errors.Is(err, ErrInvalidKey) && !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ParseObjectKey(%q) = %v, want invalid/unsafe", key, err)
		}
	}
	malformed := []string{
		"unknown/" + validUUID + ".png",
		"avatars/" + validUUID + ".gif",
		"avatars/" + validUUID + ".PNG",
		"avatars/" + strings.ToUpper(validUUID) + ".png",
		"avatars/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.exe",
		"avatars/019bf3d0-7c8a-6b2e-9a41-2f6c1d8e9a10.png", // UUID v6
		"avatars/019bf3d0-7c8a-7b2e-ca41-2f6c1d8e9a10.png", // wrong variant
		"avatars/not-a-uuid.png",
		"avatars/" + validUUID + ".png.extra",
		"avatars/" + validUUID + ".ndjson",
		"audit-exports/" + validUUID + ".png",
	}
	for _, key := range malformed {
		if _, err := ParseObjectKey(key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ParseObjectKey(%q) = %v, want ErrInvalidKey", key, err)
		}
	}
}

func TestValidateObjectName(t *testing.T) {
	const name = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png"
	if err := ValidateObjectName(KindAvatar, name); err != nil {
		t.Fatalf("valid name rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		"../" + name,
		"/" + name,
		`a\` + name,
		"sub/" + name,
		"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.exe",
		"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png\x00",
		"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png\n",
		"019bf3d0-7c8a-6b2e-9a41-2f6c1d8e9a10.png",
	} {
		if err := ValidateObjectName(KindAvatar, bad); err == nil {
			t.Errorf("ValidateObjectName(%q) accepted", bad)
		}
	}
}

func TestKindMetadata(t *testing.T) {
	kinds := KnownKinds()
	if len(kinds) != 4 {
		t.Fatalf("kinds = %v", kinds)
	}
	kinds[0] = "mutated"
	if KnownKinds()[0] != KindAvatar {
		t.Fatal("KnownKinds returned internal slice")
	}
	exts := KindAvatar.Extensions()
	exts[0] = "mutated"
	if KindAvatar.Extensions()[0] != "png" {
		t.Fatal("Extensions returned internal slice")
	}
	if KindAvatar.Access() != AccessAuthenticated ||
		KindBranding.Access() != AccessPublic ||
		KindLoginBackground.Access() != AccessPublic ||
		KindAuditExport.Access() != AccessAuthorized {
		t.Fatal("unexpected access classes")
	}
	if KindAvatar.Valid() != true || Kind("bad").Valid() {
		t.Fatal("Valid mismatch")
	}
}
