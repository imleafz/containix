package authz_test

import (
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/imleafz/containix/internal/authz"
)

func expectedTemplates() map[authz.TemplateKey][]string {
	return map[authz.TemplateKey][]string{
		authz.TemplatePlatformAdmin: {
			"*",
		},
		authz.TemplatePlatformOperator: {
			"environment:list", "environment:read", "environment:update",
			"node:list", "node:read", "node:update", "node:manage",
			"node_file:list", "node_file:read",
			"team:list", "team:read",
			"role:list", "settings:read", "audit:read",
			"container:list", "container:read", "container:use", "container:create",
			"container:update", "container:delete", "container:logs", "container:exec", "container:share",
			"image:list", "image:read", "image:create", "image:update",
			"image:delete", "image:scan", "image:cancel", "image:share",
			"volume:list", "volume:read", "volume:create", "volume:delete", "volume:use", "volume:share",
			"network:list", "network:read", "network:create", "network:delete", "network:use", "network:share",
			"project:list", "project:read", "project:create", "project:update",
			"project:delete", "project:use", "project:logs",
			"service:list", "service:read", "service:create", "service:update", "service:delete", "service:logs",
			"config:list", "config:read", "config:create", "config:update", "config:delete",
			"secret:list", "secret:create", "secret:update", "secret:delete",
			"registry:list", "registry:read", "registry:create", "registry:update", "registry:delete",
		},
		authz.TemplatePlatformViewer: {
			"environment:list", "environment:read",
			"node:list", "node:read",
			"node_file:list", "node_file:read",
			"team:list", "team:read",
			"role:list", "settings:read", "audit:read",
			"container:list", "container:read", "container:logs",
			"image:list", "image:read",
			"volume:list", "volume:read",
			"network:list", "network:read",
			"project:list", "project:read", "project:logs",
			"service:list", "service:read", "service:logs",
			"config:list", "config:read",
			"secret:list",
			"registry:list", "registry:read",
		},
		authz.TemplateTeamOwner: {
			"team:read", "team:update",
			"membership:manage",
			"role:list",
			"environment:list", "environment:read", "environment:update",
			"node:list", "node:read",
			"node_file:list", "node_file:read",
			"container:list", "container:read", "container:use", "container:create",
			"container:update", "container:delete", "container:logs", "container:exec", "container:share",
			"image:list", "image:read", "image:create", "image:update",
			"image:delete", "image:scan", "image:cancel", "image:share",
			"volume:list", "volume:read", "volume:create", "volume:delete", "volume:use", "volume:share",
			"network:list", "network:read", "network:create", "network:delete", "network:use", "network:share",
			"project:list", "project:read", "project:create", "project:update",
			"project:delete", "project:use", "project:logs",
			"service:list", "service:read", "service:create", "service:update", "service:delete", "service:logs",
			"config:list", "config:read", "config:create", "config:update", "config:delete",
			"secret:list", "secret:create", "secret:update", "secret:delete",
			"registry:list", "registry:read", "registry:create", "registry:update", "registry:delete",
		},
		authz.TemplateTeamOperator: {
			"role:list",
			"environment:list", "environment:read",
			"node:list", "node:read",
			"node_file:list", "node_file:read",
			"container:list", "container:read", "container:use", "container:create",
			"container:update", "container:delete", "container:logs", "container:exec",
			"image:list", "image:read", "image:create", "image:update",
			"image:delete", "image:scan", "image:cancel",
			"volume:list", "volume:read", "volume:create", "volume:delete", "volume:use",
			"network:list", "network:read", "network:create", "network:delete", "network:use",
			"project:list", "project:read", "project:create", "project:update",
			"project:delete", "project:use", "project:logs",
			"service:list", "service:read", "service:create", "service:update", "service:delete", "service:logs",
			"config:list", "config:read", "config:create", "config:update", "config:delete",
			"secret:list", "secret:create", "secret:update", "secret:delete",
			"registry:list", "registry:read", "registry:create", "registry:update", "registry:delete",
		},
		authz.TemplateTeamViewer: {
			"role:list",
			"environment:list", "environment:read",
			"node:list", "node:read",
			"node_file:list", "node_file:read",
			"container:list", "container:read", "container:logs",
			"image:list", "image:read",
			"volume:list", "volume:read",
			"network:list", "network:read",
			"project:list", "project:read", "project:logs",
			"service:list", "service:read", "service:logs",
			"config:list", "config:read",
			"secret:list",
			"registry:list", "registry:read",
		},
	}
}

func sortedCopy(exprs []string) []string {
	out := append([]string(nil), exprs...)
	sort.Strings(out)
	return out
}

func TestBuiltinTemplatesMatchSecurityBaseline(t *testing.T) {
	expected := expectedTemplates()
	if len(expected) != 6 {
		t.Fatalf("expected 6 templates, got %d", len(expected))
	}

	all := authz.AllTemplates()
	if len(all) != 6 {
		t.Fatalf("AllTemplates len = %d, want 6", len(all))
	}
	wantOrder := []authz.TemplateKey{
		authz.TemplatePlatformAdmin,
		authz.TemplatePlatformOperator,
		authz.TemplatePlatformViewer,
		authz.TemplateTeamOwner,
		authz.TemplateTeamOperator,
		authz.TemplateTeamViewer,
	}
	for i, key := range wantOrder {
		if all[i].Key != key {
			t.Fatalf("AllTemplates[%d] = %q, want %q", i, all[i].Key, key)
		}
	}
	if !authz.IsBuiltinTemplate(authz.TemplatePlatformAdmin) || authz.IsBuiltinTemplate("custom") {
		t.Fatal("IsBuiltinTemplate mismatch")
	}

	counts := map[authz.TemplateKey]int{
		authz.TemplatePlatformAdmin:    1,
		authz.TemplatePlatformOperator: 70,
		authz.TemplatePlatformViewer:   31,
		authz.TemplateTeamOwner:        67,
		authz.TemplateTeamOperator:     59,
		authz.TemplateTeamViewer:       27,
	}

	for _, template := range all {
		wantExprs := expected[template.Key]
		if len(wantExprs) != counts[template.Key] {
			t.Fatalf("expected %q fixture count = %d, want %d", template.Key, len(wantExprs), counts[template.Key])
		}
		want := sortedCopy(wantExprs)
		got := template.Permissions()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s permissions mismatch:\n got: %v\nwant: %v", template.Key, got, want)
		}
		expanded, err := authz.ExpandTemplate(template.Key)
		if err != nil || !reflect.DeepEqual(expanded, want) {
			t.Errorf("ExpandTemplate(%s) = %v, %v; want %v", template.Key, expanded, err, want)
		}
		if !reflect.DeepEqual(template.Expand(), want) {
			t.Errorf("%s.Expand mismatch", template.Key)
		}

		wantChannel := authz.ChannelPlatform
		if template.Key == authz.TemplateTeamOwner || template.Key == authz.TemplateTeamOperator || template.Key == authz.TemplateTeamViewer {
			wantChannel = authz.ChannelTeam
		}
		if template.Channel != wantChannel {
			t.Errorf("%s channel = %q, want %q", template.Key, template.Channel, wantChannel)
		}
		if !template.Builtin {
			t.Errorf("%s Builtin = false", template.Key)
		}
		wantWildcard := template.Key == authz.TemplatePlatformAdmin
		if template.Wildcard != wantWildcard {
			t.Errorf("%s Wildcard = %v, want %v", template.Key, template.Wildcard, wantWildcard)
		}
		wantGlobalScope := wantChannel == authz.ChannelPlatform
		if template.GlobalEnvironmentScope != wantGlobalScope || authz.HasGlobalEnvironmentScope(template.Key) != wantGlobalScope {
			t.Errorf("%s globalScope = %v / helper %v, want %v",
				template.Key, template.GlobalEnvironmentScope, authz.HasGlobalEnvironmentScope(template.Key), wantGlobalScope)
		}
		lookup, ok := authz.LookupTemplate(template.Key)
		if !ok || lookup.Key != template.Key || !reflect.DeepEqual(lookup.Permissions(), want) {
			t.Errorf("LookupTemplate(%s) = %+v, %v", template.Key, lookup, ok)
		}
		if err := authz.ValidateBuiltinTemplatePermissions(template.Key, want); err != nil {
			t.Errorf("ValidateBuiltinTemplatePermissions(%s) valid set error = %v", template.Key, err)
		}

		// 模板全部动作必须属于静态目录；仅 platform_admin 可含 *。
		wildcards := 0
		for _, expr := range got {
			if authz.IsWildcard(expr) {
				wildcards++
				if template.Key != authz.TemplatePlatformAdmin {
					t.Errorf("%s contains wildcard", template.Key)
				}
				continue
			}
			if !authz.IsCatalogAction(expr) {
				t.Errorf("%s contains unknown action %q", template.Key, expr)
			}
		}
		if wantWildcard && wildcards != 1 {
			t.Errorf("%s wildcard count = %d, want 1", template.Key, wildcards)
		}
		if !wantWildcard && wildcards != 0 {
			t.Errorf("%s wildcard count = %d, want 0", template.Key, wildcards)
		}

		if template.Channel == authz.ChannelTeam {
			if _, err := authz.ValidateTeamPermissionList(got); err != nil {
				t.Errorf("%s must satisfy team restrictions: %v", template.Key, err)
			}
			for _, expr := range got {
				if authz.IsTeamForbidden(expr) {
					t.Errorf("%s contains team-forbidden action %q", template.Key, expr)
				}
			}
		} else if template.Key != authz.TemplatePlatformAdmin {
			if _, err := authz.ValidatePermissionList(got); err != nil {
				t.Errorf("%s must satisfy catalog action validation: %v", template.Key, err)
			}
		}
	}
}

func TestTemplateRestrictionsAndOmissions(t *testing.T) {
	contains := func(key authz.TemplateKey, expr string) bool {
		exprs, err := authz.ExpandTemplate(key)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range exprs {
			if item == expr {
				return true
			}
		}
		return false
	}
	for _, key := range []authz.TemplateKey{authz.TemplatePlatformOperator, authz.TemplatePlatformViewer} {
		for _, forbidden := range []string{"config:share", "secret:share", "node_file:update"} {
			if contains(key, forbidden) {
				t.Errorf("%s must not contain %q", key, forbidden)
			}
		}
	}
	for _, key := range []authz.TemplateKey{authz.TemplateTeamOwner, authz.TemplateTeamOperator, authz.TemplateTeamViewer} {
		for _, forbidden := range []string{
			"config:share", "secret:share", "node_file:update",
			"environment:manage", "environment:claim", "environment:create", "environment:delete",
			"user:list", "settings:update", "identity:list", "notification:read", "audit:manage",
			"node:update", "node:manage", "team:list", "team:create", "team:delete",
		} {
			if contains(key, forbidden) {
				t.Errorf("%s must not contain %q", key, forbidden)
			}
		}
	}
	for _, forbidden := range []string{"container:share", "image:share", "volume:share", "network:share"} {
		if contains(authz.TemplateTeamOperator, forbidden) {
			t.Errorf("team_operator must not contain %q", forbidden)
		}
	}
	for _, forbidden := range []string{"environment:update", "membership:manage", "team:read", "team:update"} {
		if contains(authz.TemplateTeamOperator, forbidden) {
			t.Errorf("team_operator must not contain %q", forbidden)
		}
	}
	for _, forbidden := range []string{"team:read", "team:update", "membership:manage"} {
		if contains(authz.TemplateTeamViewer, forbidden) {
			t.Errorf("team_viewer must not contain %q", forbidden)
		}
	}
	if !contains(authz.TemplateTeamOwner, "membership:manage") || !contains(authz.TemplateTeamOwner, "team:update") {
		t.Error("team_owner must contain team governance actions")
	}
	if !contains(authz.TemplatePlatformOperator, "node:update") || !contains(authz.TemplatePlatformOperator, "node:manage") {
		t.Error("platform_operator must contain node update/manage")
	}
	if contains(authz.TemplatePlatformOperator, "environment:create") || contains(authz.TemplatePlatformOperator, "user:list") {
		t.Error("platform_operator must not contain user or environment create actions")
	}
}

func TestTemplateExpandCopiesAndUnknownTemplate(t *testing.T) {
	first, err := authz.ExpandTemplate(authz.TemplateTeamViewer)
	if err != nil {
		t.Fatal(err)
	}
	first[0] = "mutated:action"
	second, err := authz.ExpandTemplate(authz.TemplateTeamViewer)
	if err != nil {
		t.Fatal(err)
	}
	if second[0] == "mutated:action" {
		t.Fatal("ExpandTemplate shares backing slice")
	}
	template, ok := authz.LookupTemplate(authz.TemplateTeamViewer)
	if !ok {
		t.Fatal("missing team_viewer")
	}
	perms := template.Permissions()
	perms[0] = "mutated:action"
	if template.Permissions()[0] == "mutated:action" {
		t.Fatal("RoleTemplate.Permissions shares backing slice")
	}
	all := authz.AllTemplates()
	all[0].Key = "mutated"
	if authz.AllTemplates()[0].Key != authz.TemplatePlatformAdmin {
		t.Fatal("AllTemplates shares backing slice")
	}

	unknown := authz.TemplateKey("custom_team_role")
	if _, ok := authz.LookupTemplate(unknown); ok {
		t.Fatal("unknown template found")
	}
	if authz.IsBuiltinTemplate(unknown) || authz.HasGlobalEnvironmentScope(unknown) {
		t.Fatal("unknown template properties wrong")
	}
	if _, err := authz.ExpandTemplate(unknown); !errors.Is(err, authz.ErrUnknownTemplate) {
		t.Fatalf("ExpandTemplate unknown error = %v, want ErrUnknownTemplate", err)
	}
	if err := authz.ValidateBuiltinTemplatePermissions(unknown, nil); !errors.Is(err, authz.ErrUnknownTemplate) {
		t.Fatalf("ValidateBuiltinTemplatePermissions unknown error = %v, want ErrUnknownTemplate", err)
	}
}

func TestValidateBuiltinTemplatePermissionsRejectsMismatches(t *testing.T) {
	operator, _ := authz.ExpandTemplate(authz.TemplatePlatformOperator)
	missingOne := operator[1:]
	extraOne := append(append([]string(nil), operator...), "secret:share")
	withWildcard := append(append([]string(nil), operator...), "*")
	duplicate := append(append([]string(nil), operator...), operator[0])

	cases := []struct {
		name  string
		key   authz.TemplateKey
		perms []string
	}{
		{"admin empty", authz.TemplatePlatformAdmin, nil},
		{"admin catalog action instead of wildcard", authz.TemplatePlatformAdmin, []string{"container:list"}},
		{"admin wildcard plus action", authz.TemplatePlatformAdmin, []string{"*", "container:list"}},
		{"admin duplicate wildcard", authz.TemplatePlatformAdmin, []string{"*", "*"}},
		{"operator missing one", authz.TemplatePlatformOperator, missingOne},
		{"operator extra forbidden", authz.TemplatePlatformOperator, extraOne},
		{"operator wildcard added", authz.TemplatePlatformOperator, withWildcard},
		{"operator duplicate", authz.TemplatePlatformOperator, duplicate},
		{"operator unknown action", authz.TemplatePlatformOperator, []string{"foo:bar"}},
		{"team viewer unavailable action", authz.TemplateTeamViewer, []string{"container:create"}},
		{"team owner share escalation", authz.TemplateTeamOwner, []string{"config:share"}},
		{"empty team template", authz.TemplateTeamOperator, nil},
	}
	for _, tc := range cases {
		err := authz.ValidateBuiltinTemplatePermissions(tc.key, tc.perms)
		if !errors.Is(err, authz.ErrTemplateMismatch) {
			t.Errorf("%s: error = %v, want ErrTemplateMismatch", tc.name, err)
		}
	}
}
