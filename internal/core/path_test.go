package core

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCleanRelativePath(t *testing.T) {
	for _, ok := range []string{
		"file.txt",
		"sub/dir/file.txt",
		"a-b_c.d/upper-FILE_01.png",
		strings.Repeat("x", MaxRelativePathBytes),
	} {
		got, err := CleanRelativePath(ok)
		if err != nil || got != ok {
			t.Errorf("CleanRelativePath(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{
		"",
		"/etc/passwd",
		`..\windows`,
		`sub\file`,
		"a\x00b",
		"a\nb",
		"a\x7fb",
		"a/../b",
		"../secret",
		"a/./b",
		"./a",
		"a//b",
		"a/",
		"/",
		"a/..",
		strings.Repeat("x", MaxRelativePathBytes+1),
	} {
		if got, err := CleanRelativePath(bad); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("CleanRelativePath(%q) = %q, %v; want ErrUnsafePath", bad, got, err)
		}
	}
}

func TestRootContainmentPrefixConfusion(t *testing.T) {
	const root = "/srv/files/root"
	cases := []struct {
		candidate string
		want      bool
	}{
		{root, true},
		{"/srv/files/root/a.txt", true},
		{"/srv/files/root/sub/dir", true},
		{"/srv/files/root2/a.txt", false}, // 前缀混淆
		{"/srv/files/root-evil", false},
		{"/srv/files", false},
		{"/srv/files/../root/a.txt", false}, // 未清理的 .. 不视为包含
		{"", false},
	}
	for _, tc := range cases {
		if got := ContainedInRoot(root, tc.candidate); got != tc.want {
			t.Errorf("ContainedInRoot(%q, %q) = %v, want %v", root, tc.candidate, got, tc.want)
		}
	}
	if !ContainedInRoot("/", "/etc/passwd") {
		t.Fatal("root / must contain absolute children")
	}
}

func TestResolveWithinRoot(t *testing.T) {
	const root = "/srv/files/root"
	if _, err := ResolveWithinRoot(root, "sub/dir/../b.txt"); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected rejection of .. segment, got %v", err)
	}
	full, err := ResolveWithinRoot(root, "sub/dir/a.txt")
	if err != nil || full != "/srv/files/root/sub/dir/a.txt" {
		t.Fatalf("ResolveWithinRoot = %q, %v", full, err)
	}
	for _, bad := range []struct{ root, rel string }{
		{root, "../root2/a.txt"},
		{root, "/etc/passwd"},
		{root, "sub/../../../etc/passwd"},
		{"/srv/files/root/", "a.txt"},
		{"relative/root", "a.txt"},
		{root, "sub/\x00/a.txt"},
	} {
		if _, err := ResolveWithinRoot(bad.root, bad.rel); !errors.Is(err, ErrUnsafePath) && !errors.Is(err, ErrPathNotContained) {
			t.Errorf("ResolveWithinRoot(%q, %q) = %v; want unsafe/not-contained", bad.root, bad.rel, err)
		}
	}
}

func TestValidateRootAndStorageKey(t *testing.T) {
	for _, root := range []string{"/data/files", "/srv/node-files"} {
		if err := ValidateRootPath(root); err != nil {
			t.Errorf("ValidateRootPath(%q) = %v", root, err)
		}
	}
	for _, root := range []string{"", "relative/path", "/srv/../etc", "/srv/x\x00y", "/srv/x\\y", "/srv/dir/"} {
		if err := ValidateRootPath(root); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateRootPath(%q) = %v", root, err)
		}
	}
	const key = "avatars/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png"
	if err := ValidateStorageObjectKey(key); err != nil {
		t.Fatalf("valid storage key rejected: %v", err)
	}
	if err := ValidateStorageObjectKey(key, "jpg"); !errors.Is(err, ErrUnsafePath) {
		t.Fatal("disallowed extension accepted")
	}
	for _, bad := range []string{
		"../avatars/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png",
		"/avatars/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png",
		"a/b/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png",
		"avatars/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.exe",
		"avatars/short.png",
	} {
		if err := ValidateStorageObjectKey(bad); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateStorageObjectKey(%q) = %v", bad, err)
		}
	}
}

func TestValidateReturnTo(t *testing.T) {
	for _, ok := range []string{"/", "/environments", "/environments/abc?tab=1"} {
		if got, err := ValidateReturnTo(ok); err != nil || got != ok {
			t.Errorf("ValidateReturnTo(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{
		"//evil.example/path",
		"///evil.example",
		`/\\evil.example`,
		`/a\b`,
		"https://evil.example",
		"http://evil.example/path",
		"javascript:alert(1)",
		"data:text/html,evil",
		" /environments",
		"/a\r\nSet-Cookie: x",
		"/a\nb",
		"/a\tb",
		"/a\x1fb",
		"/a\x7fb",
		"/a\x00b",
		"/%2F%2Fevil.example",
		"/%5Cevil",
		"/a%0d%0aSet-Cookie:x",
		"/a%00b",
		"/a%09b",
		"/a%252Fb",
		"",
	} {
		if _, err := ValidateReturnTo(bad); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateReturnTo(%q) = %v", bad, err)
		}
		if got := LoginRedirectPath(bad); got != "/login?return_to=%2F" {
			t.Errorf("LoginRedirectPath(%q) = %q, want fallback /", bad, got)
		}
	}
	if got := LoginRedirectPath("//evil.example"); got != "/login?return_to=%2F" {
		t.Fatalf("LoginRedirectPath fallback = %q", got)
	}
	if got := LoginRedirectPath("/environments"); got != "/login?return_to=%2Fenvironments" {
		t.Fatalf("LoginRedirectPath = %q", got)
	}
	// 安全的单层/双层编码仍可接受。
	for _, ok := range []string{"/a%20b", "/a%2520b"} {
		if got, err := ValidateReturnTo(ok); err != nil || got != ok {
			t.Errorf("ValidateReturnTo(%q) = %q, %v", ok, got, err)
		}
	}
	// 任意深度多层编码（4/6/8 层）的斜杠、反斜杠与控制字符都必须拒绝，避免固定轮数绕过。
	for _, base := range []string{"/a%252525252Fb%zz", "/a%252525252Fb%", "/a%2Fb", "/a%5Cb", "/a%0Db", "/a%00b"} {
		encoded := base
		for depth := 1; depth <= 8; depth++ {
			encoded = strings.ReplaceAll(encoded, "%", "%25")
			if depth < 4 {
				continue
			}
			if _, err := ValidateReturnTo(encoded); !errors.Is(err, ErrUnsafePath) {
				t.Errorf("ValidateReturnTo(depth=%d %q) accepted: %v", depth, encoded, err)
			}
			if _, err := ValidateEncodedReturnTo(encoded); !errors.Is(err, ErrUnsafePath) {
				t.Errorf("ValidateEncodedReturnTo(depth=%d %q) accepted: %v", depth, encoded, err)
			}
			if got := LoginRedirectPath(encoded); got != "/login?return_to=%2F" {
				t.Errorf("LoginRedirectPath(depth=%d) = %q, want fallback", depth, got)
			}
		}
	}
}

func TestValidateReturnToBoundedLengthAndDecodeWork(t *testing.T) {
	maxPath := "/" + strings.Repeat("a", MaxReturnToBytes-1)
	if got, err := ValidateReturnTo(maxPath); err != nil || got != maxPath {
		t.Fatalf("boundary return_to rejected: err=%v", err)
	}
	tooLong := maxPath + "a"
	if _, err := ValidateReturnTo(tooLong); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("oversized return_to accepted: %v", err)
	}
	if _, err := ValidateEncodedReturnTo(tooLong); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("oversized encoded return_to accepted")
	}
	if got := LoginRedirectPath(tooLong); got != "/login?return_to=%2F" {
		t.Fatalf("oversized LoginRedirectPath = %q", got)
	}

	// 1000 层嵌套编码（约 2 KiB，低于长度上限）必须快速 fail-closed 拒绝并回退 /。
	nested := "/%" + strings.Repeat("25", 1000) + "2F"
	start := time.Now()
	for i := 0; i < 64; i++ {
		if _, err := ValidateReturnTo(nested); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("deep nested return_to accepted: %v", err)
		}
		if _, err := ValidateEncodedReturnTo(nested); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("deep nested encoded return_to accepted")
		}
		if got := LoginRedirectPath(nested); got != "/login?return_to=%2F" {
			t.Fatalf("deep nested LoginRedirectPath = %q", got)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("deep nested return_to validation took %s", elapsed)
	}

	// 分配量必须受长度/轮数预算约束，不能随嵌套深度线性增长。
	allocs := testing.AllocsPerRun(10, func() {
		_, _ = ValidateReturnTo(nested)
		_, _ = ValidateEncodedReturnTo(tooLong)
		_ = LoginRedirectPath(tooLong)
	})
	if allocs > 100 {
		t.Fatalf("return_to validation allocations = %.1f, want <= 100", allocs)
	}
}
