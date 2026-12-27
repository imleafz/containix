package authz_test

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
)

func expectedCatalog() map[string]struct{ platformOnly, teamForbidden bool } {
	out := map[string]struct{ platformOnly, teamForbidden bool }{}
	add := func(resource string, names []string, platformOnly, teamForbidden bool) {
		for _, name := range names {
			out[resource+":"+name] = struct{ platformOnly, teamForbidden bool }{platformOnly, teamForbidden}
		}
	}
	add("user", []string{"list", "read", "create", "update", "delete"}, true, true)
	add("team", []string{"list", "create", "delete"}, true, true)
	add("team", []string{"read", "update"}, false, false)
	add("membership", []string{"manage"}, false, false)
	add("role", []string{"list"}, false, false)
	add("settings", []string{"read", "update"}, true, true)
	add("audit", []string{"read", "manage"}, true, true)
	add("identity", []string{"list", "read", "manage", "use"}, true, true)
	add("notification", []string{"read", "manage"}, true, true)
	add("environment", []string{"list", "read", "update"}, false, false)
	add("environment", []string{"create", "delete", "manage", "claim"}, true, true)
	add("node", []string{"list", "read"}, false, false)
	add("node", []string{"update", "manage"}, true, true)
	add("node_file", []string{"list", "read"}, false, false)
	add("node_file", []string{"update"}, true, true)
	add("container", []string{"list", "read", "use", "create", "update", "delete", "logs", "exec", "share"}, false, false)
	add("image", []string{"list", "read", "create", "update", "delete", "scan", "cancel", "share"}, false, false)
	add("volume", []string{"list", "read", "create", "delete", "use", "share"}, false, false)
	add("network", []string{"list", "read", "create", "delete", "use", "share"}, false, false)
	add("project", []string{"list", "read", "create", "update", "delete", "use", "logs"}, false, false)
	add("service", []string{"list", "read", "create", "update", "delete", "logs"}, false, false)
	add("config", []string{"list", "read", "create", "update", "delete"}, false, false)
	add("config", []string{"share"}, false, true)
	add("secret", []string{"list", "create", "update", "delete"}, false, false)
	add("secret", []string{"share"}, false, true)
	add("registry", []string{"list", "read", "create", "update", "delete"}, false, false)
	return out
}

func TestCatalogMatchesSecurityBaseline(t *testing.T) {
	expected := expectedCatalog()
	if len(expected) != 94 {
		t.Fatalf("test expectation count = %d, want 94", len(expected))
	}

	all := authz.AllActions()
	if len(all) != len(expected) {
		t.Fatalf("AllActions len = %d, want %d", len(all), len(expected))
	}
	wantOrder := make([]string, 0, len(expected))
	for expr := range expected {
		wantOrder = append(wantOrder, expr)
	}
	sort.Strings(wantOrder)

	platformOnlyCount := 0
	teamForbiddenCount := 0
	for i, info := range all {
		expr := info.Expression()
		if expr != wantOrder[i] {
			t.Fatalf("all[%d] = %q, want sorted %q", i, expr, wantOrder[i])
		}
		want, ok := expected[expr]
		if !ok {
			t.Fatalf("unexpected catalog action %q", expr)
		}
		if info.Resource != info.Action.Resource() || info.Name != info.Action.Name() ||
			info.Resource+":"+info.Name != expr {
			t.Errorf("%q resource/name fields inconsistent: %+v", expr, info)
		}
		if info.PlatformOnly != want.platformOnly || info.TeamForbidden != want.teamForbidden {
			t.Errorf("%q flags = (platformOnly=%v, teamForbidden=%v), want (%v, %v)",
				expr, info.PlatformOnly, info.TeamForbidden, want.platformOnly, want.teamForbidden)
		}
		if info.PlatformOnly && !info.TeamForbidden {
			t.Errorf("%q platform-only must also be team-forbidden", expr)
		}
		if info.PlatformOnly {
			platformOnlyCount++
		}
		if info.TeamForbidden {
			teamForbiddenCount++
		}
		got, err := authz.ParseAction(expr)
		if err != nil || string(got) != expr {
			t.Errorf("ParseAction(%q) = %q, %v", expr, got, err)
		}
		if !authz.IsCatalogAction(expr) {
			t.Errorf("IsCatalogAction(%q) = false", expr)
		}
		if authz.IsPlatformOnly(expr) != want.platformOnly || authz.IsTeamForbidden(expr) != want.teamForbidden {
			t.Errorf("helper flags mismatch for %q", expr)
		}
		looked, ok := authz.LookupAction(expr)
		if !ok || looked != info {
			t.Errorf("LookupAction(%q) = %+v, %v", expr, looked, ok)
		}
	}
	if platformOnlyCount != 25 {
		t.Errorf("platform-only count = %d, want 25", platformOnlyCount)
	}
	if teamForbiddenCount != 27 {
		t.Errorf("team-forbidden count = %d, want 27", teamForbiddenCount)
	}

	for expr := range expected {
		if !authz.IsCatalogAction(expr) {
			t.Errorf("missing catalog action %q", expr)
		}
	}
}

func TestCatalogRequiresNotableActionsAndExclusions(t *testing.T) {
	for _, expr := range []string{
		"node_file:list", "node_file:read", "node_file:update",
		"image:scan", "image:cancel",
		"container:share", "image:share", "volume:share", "network:share", "config:share", "secret:share",
		"secret:list", "secret:create", "secret:update", "secret:delete",
		"environment:read", "environment:update", "environment:manage", "environment:claim",
		"node:update", "node:manage",
	} {
		if !authz.IsCatalogAction(expr) {
			t.Errorf("catalog missing %q", expr)
		}
	}
	for _, expr := range []string{
		"secret:read", "environment:use", "volume:update", "network:update",
		"container:pull", "image:pull", "image:tag", "container:start", "container:stop",
		"secret:read:extra", "*", "container:*", "*:list",
	} {
		if authz.IsCatalogAction(expr) {
			t.Errorf("catalog unexpectedly includes %q", expr)
		}
	}
	if !authz.IsPlatformOnly("node_file:update") || !authz.IsPlatformOnly("environment:manage") {
		t.Fatal("platform-only flags missing")
	}
	if authz.IsPlatformOnly("config:share") || !authz.IsTeamForbidden("config:share") {
		t.Fatal("config:share must be team-forbidden but not marked platform-only")
	}
	if authz.IsPlatformOnly("secret:share") || !authz.IsTeamForbidden("secret:share") {
		t.Fatal("secret:share must be team-forbidden but not marked platform-only")
	}
	if !authz.IsPlatformOnly("environment:claim") || !authz.IsTeamForbidden("environment:claim") {
		t.Fatal("environment:claim must be platform-only and team-forbidden")
	}
}

func TestParseActionRejectsInvalidExpressionsAndWildcards(t *testing.T) {
	invalidSyntax := []string{
		"", " ", "container", ":list", "container:", "container:list:extra",
		"Container:list", "container:List", "container-list", "container: list",
		" container:list", "container:list ", "container:list\n", "容器:读取",
		"9container:list", "container:9list", "container:list/read", "container:*",
		"*:list", "**", "container:**", "ENVIRONMENT:read", "environment:READ",
	}
	for _, expr := range invalidSyntax {
		_, err := authz.ParseAction(expr)
		if !errors.Is(err, authz.ErrInvalidExpression) {
			t.Errorf("ParseAction(%q) error = %v, want ErrInvalidExpression", expr, err)
		}
		var ve *authz.ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("ParseAction(%q) error type = %T, want *authz.ValidationError", expr, err)
			continue
		}
		if ve.Code != core.FieldInvalidFormat || ve.Index != 0 || ve.Permission != expr {
			t.Errorf("ParseAction(%q) validation error = %+v", expr, ve)
		}
		fe := ve.FieldError("permissions")
		if fe.Field != "permissions" || fe.Code != core.FieldInvalidFormat || fe.Message == "" {
			t.Errorf("FieldError(%q) = %+v", expr, fe)
		}
	}

	unknown := []string{
		"foo:bar", "secret:read", "environment:use", "volume:update", "network:update",
		"container:start", "image:pull", "user:manage", "settings:delete", "team:manage",
		"environment:restart", "registry:share", "node_file:write", "notification:create",
	}
	for _, expr := range unknown {
		_, err := authz.ParseAction(expr)
		if !errors.Is(err, authz.ErrUnknownPermission) {
			t.Errorf("ParseAction(%q) error = %v, want ErrUnknownPermission", expr, err)
			continue
		}
		var ve *authz.ValidationError
		if errors.As(err, &ve) {
			if ve.Code != core.FieldUnsupportedValue {
				t.Errorf("ParseAction(%q) code = %q, want unsupported_value", expr, ve.Code)
			}
		} else {
			t.Errorf("ParseAction(%q) error type = %T", expr, err)
		}
		if authz.IsCatalogAction(expr) || authz.IsPlatformOnly(expr) || authz.IsTeamForbidden(expr) {
			t.Errorf("unknown expression %q reported as catalog member", expr)
		}
		if _, ok := authz.LookupAction(expr); ok {
			t.Errorf("LookupAction(%q) ok for unknown expression", expr)
		}
	}

	for _, expr := range []string{"*", " *", "* "} {
		_, err := authz.ParseAction(expr)
		if expr == "*" {
			if !errors.Is(err, authz.ErrWildcardNotAllowed) {
				t.Errorf("ParseAction(%q) error = %v, want ErrWildcardNotAllowed", expr, err)
			}
			var ve *authz.ValidationError
			if errors.As(err, &ve) && ve.Code != core.FieldNotAllowed {
				t.Errorf("wildcard validation code = %q, want not_allowed", ve.Code)
			}
		} else if !errors.Is(err, authz.ErrInvalidExpression) {
			t.Errorf("ParseAction(%q) error = %v, want ErrInvalidExpression", expr, err)
		}
	}
	if !authz.IsWildcard("*") || authz.IsWildcard("**") || authz.IsWildcard("container:*") {
		t.Fatal("IsWildcard must match only exact *")
	}
}

func TestCatalogCopiesAreIndependent(t *testing.T) {
	first := authz.AllActions()
	if len(first) == 0 {
		t.Fatal("empty catalog")
	}
	original := first[0].Expression()
	first[0].Action = "mutated:action"
	first[0].Resource = "mutated"
	second := authz.AllActions()
	if second[0].Expression() != original || second[0].Resource != "container" && second[0].Resource == "mutated" {
		t.Fatalf("AllActions shares backing state: %+v", second[0])
	}
	if !strings.Contains(original, ":") {
		t.Fatalf("unexpected original expression %q", original)
	}
}

func TestValidationErrorNilReceiver(t *testing.T) {
	var ve *authz.ValidationError
	if ve.Error() != "" || ve.Unwrap() != nil {
		t.Fatal("nil ValidationError methods must be safe")
	}
	if fe := ve.FieldError("permissions"); fe.Field != "permissions" || fe.Code != core.FieldInvalidFormat {
		t.Fatalf("nil FieldError = %+v", fe)
	}
}

func FuzzParseAction(f *testing.F) {
	for _, seed := range []string{
		"*", "", "container:list", "config:share", "environment:manage",
		"environment:use", "secret:read", "Container:list", "foo:bar",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, expr string) {
		action, err := authz.ParseAction(expr)
		if err == nil {
			if !authz.IsCatalogAction(expr) || string(action) != expr {
				t.Fatalf("ParseAction accepted %q as %q not in catalog", expr, action)
			}
			info, ok := authz.LookupAction(expr)
			if !ok || info.Expression() != expr {
				t.Fatalf("LookupAction(%q) = %+v, %v", expr, info, ok)
			}
			return
		}
		if authz.IsCatalogAction(expr) {
			t.Fatalf("ParseAction(%q) failed (%v) despite catalog membership", expr, err)
		}
		if expr == authz.Wildcard && !errors.Is(err, authz.ErrWildcardNotAllowed) {
			t.Fatalf("wildcard error = %v, want ErrWildcardNotAllowed", err)
		}
	})
}
