package authz_test

import (
	"errors"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
)

func TestParseScopeLevel(t *testing.T) {
	valid := map[string]authz.ScopeLevel{
		"environment:read":   authz.ScopeLevelRead,
		"environment:use":    authz.ScopeLevelUse,
		"environment:manage": authz.ScopeLevelManage,
	}
	for expr, want := range valid {
		got, err := authz.ParseScopeLevel(expr)
		if err != nil || got != want {
			t.Errorf("ParseScopeLevel(%q) = %q, %v; want %q", expr, got, err, want)
		}
		if !authz.IsScopeLevel(expr) || !got.Valid() {
			t.Errorf("scope level %q not reported valid", expr)
		}
	}

	invalid := []string{
		"", " ", "environment", "environment:list", "environment:update",
		"environment:create", "environment:delete", "environment:claim",
		"environment:read:extra", "environment:read ", " environment:read",
		"Environment:Read", "environment:READ", "environment:*", "*",
		"container:read", "container:list", "secret:list", "role:list",
		"environment:use/extra", "environment：read", "foo:bar",
	}
	for _, expr := range invalid {
		got, err := authz.ParseScopeLevel(expr)
		if got != "" {
			t.Errorf("ParseScopeLevel(%q) returned %q on error", expr, got)
		}
		if !errors.Is(err, authz.ErrInvalidScopeLevel) {
			t.Errorf("ParseScopeLevel(%q) error = %v, want ErrInvalidScopeLevel", expr, err)
		}
		var ve *authz.ValidationError
		if !errors.As(err, &ve) || ve.Code != core.FieldUnsupportedValue {
			t.Errorf("ParseScopeLevel(%q) validation error = %+v", expr, err)
		}
		if authz.IsScopeLevel(expr) {
			t.Errorf("IsScopeLevel(%q) = true", expr)
		}
	}
}

func TestScopeLevelOrderingAndSatisfies(t *testing.T) {
	all := authz.AllScopeLevels()
	want := []authz.ScopeLevel{authz.ScopeLevelRead, authz.ScopeLevelUse, authz.ScopeLevelManage}
	if len(all) != len(want) {
		t.Fatalf("AllScopeLevels = %v", all)
	}
	for i := range want {
		if all[i] != want[i] {
			t.Fatalf("AllScopeLevels[%d] = %q, want %q", i, all[i], want[i])
		}
	}
	all[0] = authz.ScopeLevel("mutated")
	if authz.AllScopeLevels()[0] != authz.ScopeLevelRead {
		t.Fatal("AllScopeLevels shares backing slice")
	}

	ranks := map[authz.ScopeLevel]int{
		authz.ScopeLevelRead:   1,
		authz.ScopeLevelUse:    2,
		authz.ScopeLevelManage: 3,
	}
	for level, rank := range ranks {
		if got := level.Rank(); got != rank {
			t.Errorf("%q Rank = %d, want %d", level, got, rank)
		}
	}
	if got := authz.ScopeLevel("invalid").Rank(); got != 0 {
		t.Errorf("invalid rank = %d, want 0", got)
	}

	satisfies := []struct {
		granted, required authz.ScopeLevel
		want              bool
	}{
		{authz.ScopeLevelRead, authz.ScopeLevelRead, true},
		{authz.ScopeLevelRead, authz.ScopeLevelUse, false},
		{authz.ScopeLevelRead, authz.ScopeLevelManage, false},
		{authz.ScopeLevelUse, authz.ScopeLevelRead, true},
		{authz.ScopeLevelUse, authz.ScopeLevelUse, true},
		{authz.ScopeLevelUse, authz.ScopeLevelManage, false},
		{authz.ScopeLevelManage, authz.ScopeLevelRead, true},
		{authz.ScopeLevelManage, authz.ScopeLevelUse, true},
		{authz.ScopeLevelManage, authz.ScopeLevelManage, true},
		{"environment:list", authz.ScopeLevelRead, false},
		{authz.ScopeLevelRead, "environment:list", false},
		{"", authz.ScopeLevelRead, false},
		{authz.ScopeLevelRead, "", false},
	}
	for _, tc := range satisfies {
		if got := tc.granted.Satisfies(tc.required); got != tc.want {
			t.Errorf("%q.Satisfies(%q) = %v, want %v", tc.granted, tc.required, got, tc.want)
		}
	}
}

func TestScopeLevelAndCatalogActionNamespacesAreIsolated(t *testing.T) {
	// environment:use 仅是范围级别，绝不是目录动作。
	if authz.IsCatalogAction("environment:use") {
		t.Fatal("environment:use must not be a catalog action")
	}
	if _, err := authz.ParseAction("environment:use"); !errors.Is(err, authz.ErrUnknownPermission) {
		t.Fatalf("ParseAction(environment:use) error = %v, want ErrUnknownPermission", err)
	}
	if _, err := authz.ParseScopeLevel("environment:use"); err != nil {
		t.Fatalf("ParseScopeLevel(environment:use) = %v", err)
	}

	// environment:read 在两个命名空间都存在，但语义独立；范围级别不授予动作。
	if _, err := authz.ParseScopeLevel("environment:read"); err != nil {
		t.Fatalf("scope level read invalid: %v", err)
	}
	info, ok := authz.LookupAction("environment:read")
	if !ok || info.PlatformOnly || info.TeamForbidden {
		t.Fatalf("catalog environment:read = %+v, %v", info, ok)
	}
	if _, err := authz.ParseAction("environment:manage"); err != nil {
		t.Fatalf("catalog environment:manage invalid: %v", err)
	}
	manageAction, _ := authz.LookupAction("environment:manage")
	if !manageAction.PlatformOnly || !manageAction.TeamForbidden {
		t.Fatalf("catalog environment:manage must be platform-only: %+v", manageAction)
	}

	// 目录动作不能当范围级别使用，即使字符串同为 environment:*。
	for _, action := range []string{"environment:list", "environment:update", "environment:read", "container:read"} {
		if action == "environment:read" {
			continue // environment:read 同时是合法范围级别
		}
		if _, err := authz.ParseScopeLevel(action); !errors.Is(err, authz.ErrInvalidScopeLevel) {
			t.Errorf("ParseScopeLevel(%q) error = %v, want ErrInvalidScopeLevel", action, err)
		}
	}
	if _, err := authz.ParseScopeLevel("environment:use/extra"); !errors.Is(err, authz.ErrInvalidScopeLevel) {
		t.Fatal("malformed scope level accepted")
	}

	// 团队可被授予 environment:manage 范围级别，但目录动作 environment:manage 仍仅平台角色可持有。
	if _, err := authz.ParseScopeLevel("environment:manage"); err != nil {
		t.Fatal(err)
	}
	if _, err := authz.ValidateTeamPermissionList([]string{"environment:manage"}); !errors.Is(err, authz.ErrPlatformOnlyPermission) {
		t.Fatalf("team role environment:manage error = %v, want ErrPlatformOnlyPermission", err)
	}
	// 范围级别值 environment:use 不能出现在角色权限集合中。
	if _, err := authz.ValidatePermissionList([]string{"environment:use"}); !errors.Is(err, authz.ErrUnknownPermission) {
		t.Fatalf("role environment:use error = %v, want ErrUnknownPermission", err)
	}
}
