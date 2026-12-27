package authz_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
)

func TestValidatePermissionList(t *testing.T) {
	input := []string{
		"container:list", "config:share", "secret:share", "node_file:update",
		"environment:manage", "user:delete", "team:read",
	}
	original := append([]string(nil), input...)
	got, err := authz.ValidatePermissionList(input)
	if err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
	want := sortedCopy([]string{
		"container:list", "config:share", "secret:share", "node_file:update",
		"environment:manage", "user:delete", "team:read",
	})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(input, original) {
		t.Fatal("ValidatePermissionList mutated input")
	}

	empty, err := authz.ValidatePermissionList(nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty list = %#v, %v", empty, err)
	}

	invalid := []struct {
		name  string
		perms []string
		want  error
		code  core.FieldErrorCode
		index int
	}{
		{"wildcard", []string{"*"}, authz.ErrWildcardNotAllowed, core.FieldNotAllowed, 0},
		{"malformed", []string{"container:"}, authz.ErrInvalidExpression, core.FieldInvalidFormat, 0},
		{"unknown", []string{"environment:use"}, authz.ErrUnknownPermission, core.FieldUnsupportedValue, 0},
		{"duplicate", []string{"container:list", "container:read", "container:list"}, authz.ErrDuplicatePermission, core.FieldDuplicate, 2},
		{"invalid after valid", []string{"container:list", "Secret:read"}, authz.ErrInvalidExpression, core.FieldInvalidFormat, 1},
		{"unknown after valid", []string{"container:list", "secret:read"}, authz.ErrUnknownPermission, core.FieldUnsupportedValue, 1},
	}
	for _, tc := range invalid {
		_, err := authz.ValidatePermissionList(tc.perms)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
		var ve *authz.ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: error type = %T", tc.name, err)
			continue
		}
		if ve.Code != tc.code || ve.Index != tc.index {
			t.Errorf("%s: index/code = %d/%q, want %d/%q", tc.name, ve.Index, ve.Code, tc.index, tc.code)
		}
	}
}

func TestValidateTeamPermissionListExhaustive(t *testing.T) {
	all := authz.AllActions()
	if len(all) != 94 {
		t.Fatalf("catalog len = %d", len(all))
	}
	for _, info := range all {
		_, err := authz.ValidateTeamPermissionList([]string{info.Expression()})
		switch {
		case info.PlatformOnly:
			if !errors.Is(err, authz.ErrPlatformOnlyPermission) {
				t.Errorf("%s: error = %v, want ErrPlatformOnlyPermission", info.Expression(), err)
			}
			var ve *authz.ValidationError
			if !errors.As(err, &ve) || ve.Code != core.FieldNotAllowed {
				t.Errorf("%s: validation error = %+v", info.Expression(), err)
			}
		case info.TeamForbidden:
			if !errors.Is(err, authz.ErrTeamForbiddenPermission) {
				t.Errorf("%s: error = %v, want ErrTeamForbiddenPermission", info.Expression(), err)
			}
		default:
			if err != nil {
				t.Errorf("%s: team-allowed action rejected: %v", info.Expression(), err)
			}
		}
	}

	valid := []string{"container:list", "container:share", "image:scan", "environment:update", "membership:manage", "team:update"}
	got, err := authz.ValidateTeamPermissionList(valid)
	if err != nil || !reflect.DeepEqual(got, sortedCopy(valid)) {
		t.Fatalf("valid team list = %v, %v", got, err)
	}

	for _, expr := range []string{"node_file:update", "environment:manage", "user:list", "settings:read", "team:create"} {
		if _, err := authz.ValidateTeamPermissionList([]string{expr}); !errors.Is(err, authz.ErrPlatformOnlyPermission) {
			t.Errorf("%s: error = %v, want ErrPlatformOnlyPermission", expr, err)
		}
	}
	for _, expr := range []string{"config:share", "secret:share"} {
		if _, err := authz.ValidateTeamPermissionList([]string{expr}); !errors.Is(err, authz.ErrTeamForbiddenPermission) {
			t.Errorf("%s: error = %v, want ErrTeamForbiddenPermission", expr, err)
		}
	}
	for _, tc := range []struct {
		name  string
		perms []string
		want  error
	}{
		{"wildcard", []string{"*"}, authz.ErrWildcardNotAllowed},
		{"duplicate", []string{"container:list", "container:list"}, authz.ErrDuplicatePermission},
		{"unknown", []string{"secret:read"}, authz.ErrUnknownPermission},
		{"scope level", []string{"environment:use"}, authz.ErrUnknownPermission},
	} {
		if _, err := authz.ValidateTeamPermissionList(tc.perms); !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestTeamRolePermissionsAntiEscalation(t *testing.T) {
	issuer, err := authz.ExpandTemplate(authz.TemplateTeamOperator)
	if err != nil {
		t.Fatal(err)
	}
	// 签发人子集合法（含重复顺序变化、排序返回）。
	requested := []string{"container:list", "container:exec", "secret:list", "registry:read"}
	got, err := authz.ValidateTeamRolePermissions(requested, issuer)
	if err != nil || !reflect.DeepEqual(got, sortedCopy(requested)) {
		t.Fatalf("subset role permissions = %v, %v", got, err)
	}
	// 空角色允许。
	if got, err := authz.ValidateTeamRolePermissions(nil, issuer); err != nil || len(got) != 0 {
		t.Fatalf("empty team role = %v, %v", got, err)
	}
	// 超过签发人权限（团队可持有动作但签发人没有）=> 防提权拒绝。
	if _, err := authz.ValidateTeamRolePermissions([]string{"container:share"}, issuer); !errors.Is(err, authz.ErrPermissionEscalation) {
		t.Fatalf("escalation error = %v, want ErrPermissionEscalation", err)
	}
	if _, err := authz.ValidateTeamRolePermissions([]string{"environment:update"}, issuer); !errors.Is(err, authz.ErrPermissionEscalation) {
		t.Fatalf("environment:update escalation error = %v", err)
	}
	// 平台专属动作即使签发人包含也必须因团队上下文拒绝。
	platformOperator, _ := authz.ExpandTemplate(authz.TemplatePlatformOperator)
	if _, err := authz.ValidateTeamRolePermissions([]string{"node_file:update"}, platformOperator); !errors.Is(err, authz.ErrPlatformOnlyPermission) {
		t.Fatalf("node_file:update error = %v, want ErrPlatformOnlyPermission", err)
	}
	if _, err := authz.ValidateTeamRolePermissions([]string{"node:update"}, platformOperator); !errors.Is(err, authz.ErrPlatformOnlyPermission) {
		t.Fatalf("node:update error = %v, want ErrPlatformOnlyPermission", err)
	}
	// config:share/secret:share 即使签发人（平台管理员 *）能覆盖也因团队上下文拒绝。
	if _, err := authz.ValidateTeamRolePermissions([]string{"config:share"}, []string{"*"}); !errors.Is(err, authz.ErrTeamForbiddenPermission) {
		t.Fatalf("config:share error = %v, want ErrTeamForbiddenPermission", err)
	}
	if _, err := authz.ValidateTeamRolePermissions([]string{"secret:share"}, []string{"*"}); !errors.Is(err, authz.ErrTeamForbiddenPermission) {
		t.Fatalf("secret:share error = %v, want ErrTeamForbiddenPermission", err)
	}
	// 平台管理员签发人（*）可授予任何团队可持有动作，但不可授予团队禁用动作。
	if _, err := authz.ValidateTeamRolePermissions(requested, []string{"*"}); err != nil {
		t.Fatalf("wildcard issuer rejected team-allowed action: %v", err)
	}
	// 未知签发人权限表达式 fail-closed。
	if _, err := authz.ValidateTeamRolePermissions(requested, []string{"container:list", "bogus:action"}); !errors.Is(err, authz.ErrUnknownPermission) {
		t.Fatalf("unknown issuer error = %v, want ErrUnknownPermission", err)
	}
	// 通配符永远不能写入团队角色。
	if _, err := authz.ValidateTeamRolePermissions([]string{"*"}, []string{"*"}); !errors.Is(err, authz.ErrWildcardNotAllowed) {
		t.Fatalf("wildcard team role error = %v, want ErrWildcardNotAllowed", err)
	}
}

func TestAPIKeyPermissions(t *testing.T) {
	issuer, _ := authz.ExpandTemplate(authz.TemplateTeamOperator)

	// personal：空=不收窄，允许包含平台专属与平台通道 share，但不得含 * / 重复 / 未知。
	empty, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopePersonal, nil, nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("personal empty = %#v, %v", empty, err)
	}
	personal := []string{"config:share", "secret:share", "node_file:update", "container:list", "user:read"}
	got, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopePersonal, personal, nil)
	if err != nil || !reflect.DeepEqual(got, sortedCopy(personal)) {
		t.Fatalf("personal permissions = %v, %v", got, err)
	}
	for _, tc := range []struct {
		name  string
		perms []string
		want  error
	}{
		{"personal wildcard", []string{"*"}, authz.ErrWildcardNotAllowed},
		{"personal duplicate", []string{"container:list", "container:list"}, authz.ErrDuplicatePermission},
		{"personal unknown", []string{"secret:read"}, authz.ErrUnknownPermission},
		{"personal unknown fail-closed", []string{"container:list", "foo:bar"}, authz.ErrUnknownPermission},
	} {
		if _, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopePersonal, tc.perms, nil); !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}

	// team：必须非空、团队可持有且不超过签发人当前权限。
	teamPerms := []string{"container:list", "image:scan", "secret:update"}
	got, err = authz.ValidateAPIKeyPermissions(authz.APIKeyScopeTeam, teamPerms, issuer)
	if err != nil || !reflect.DeepEqual(got, sortedCopy(teamPerms)) {
		t.Fatalf("team permissions = %v, %v", got, err)
	}
	testCases := []struct {
		name  string
		perms []string
		iss   []string
		want  error
		code  core.FieldErrorCode
	}{
		{"team empty", nil, issuer, authz.ErrEmptyPermissions, core.FieldRequired},
		{"team wildcard", []string{"*"}, []string{"*"}, authz.ErrWildcardNotAllowed, core.FieldNotAllowed},
		{"team platform-only", []string{"node_file:update"}, issuer, authz.ErrPlatformOnlyPermission, core.FieldNotAllowed},
		{"team platform-only node manage", []string{"node:manage"}, issuer, authz.ErrPlatformOnlyPermission, core.FieldNotAllowed},
		{"team config share", []string{"config:share"}, []string{"*"}, authz.ErrTeamForbiddenPermission, core.FieldNotAllowed},
		{"team secret share", []string{"secret:share"}, []string{"*"}, authz.ErrTeamForbiddenPermission, core.FieldNotAllowed},
		{"team exceeds issuer", []string{"container:share"}, issuer, authz.ErrPermissionEscalation, core.FieldNotAllowed},
		{"team exceeds issuer env update", []string{"environment:update"}, issuer, authz.ErrPermissionEscalation, core.FieldNotAllowed},
		{"team duplicate", []string{"container:list", "container:list"}, issuer, authz.ErrDuplicatePermission, core.FieldDuplicate},
		{"team unknown", []string{"container:start"}, issuer, authz.ErrUnknownPermission, core.FieldUnsupportedValue},
		{"team issuer unknown", []string{"container:list"}, []string{"not:a:action"}, authz.ErrInvalidExpression, core.FieldInvalidFormat},
	}
	for _, tc := range testCases {
		_, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopeTeam, tc.perms, tc.iss)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
		var ve *authz.ValidationError
		if !errors.As(err, &ve) || ve.Code != tc.code {
			t.Errorf("%s: validation error = %+v, want code %q", tc.name, err, tc.code)
		}
	}
	if _, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopeTeam, []string{"container:list"}, nil); !errors.Is(err, authz.ErrPermissionEscalation) {
		t.Fatalf("team key without issuer permissions error = %v, want ErrPermissionEscalation", err)
	}
	if _, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopeTeam, []string{"container:list"}, []string{"*"}); err != nil {
		t.Fatalf("team key with wildcard issuer rejected team-allowed action: %v", err)
	}
	if _, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScope("global"), nil, nil); !errors.Is(err, authz.ErrInvalidAPIKeyScope) {
		t.Fatalf("invalid scope error = %v, want ErrInvalidAPIKeyScope", err)
	}
	// 便捷函数与通用入口一致。
	if _, err := authz.ValidateTeamAPIKeyPermissions(teamPerms, issuer); err != nil {
		t.Fatalf("ValidateTeamAPIKeyPermissions valid: %v", err)
	}
	if _, err := authz.ValidatePlatformRolePermissions([]string{"config:share", "node_file:update"}); err != nil {
		t.Fatalf("ValidatePlatformRolePermissions valid: %v", err)
	}
}

func TestValidatePermissionGrantAndRoleAssignment(t *testing.T) {
	cases := []struct {
		name      string
		issuer    []string
		requested []string
		want      error
	}{
		{"empty to empty", nil, nil, nil},
		{"exact subset", []string{"container:list", "container:read"}, []string{"container:list"}, nil},
		{"empty requested is subset", []string{"container:list"}, nil, nil},
		{"wildcard issuer covers action", []string{"*"}, []string{"container:list", "user:delete", "config:share"}, nil},
		{"wildcard covers wildcard", []string{"*"}, []string{"*"}, nil},
		{"wildcard issuer with unknown entry fails closed", []string{"*", "foo:bar"}, []string{"container:list"}, authz.ErrUnknownPermission},
		{"missing action", []string{"container:list"}, []string{"container:read"}, authz.ErrPermissionEscalation},
		{"wildcard requested from non-wildcard", []string{"container:list"}, []string{"*"}, authz.ErrPermissionEscalation},
		{"wildcard requested empty issuer", nil, []string{"*"}, authz.ErrPermissionEscalation},
		{"unknown requested fails closed", []string{"*"}, []string{"secret:read"}, authz.ErrUnknownPermission},
		{"malformed requested fails closed", []string{"*"}, []string{"container:*"}, authz.ErrInvalidExpression},
		{"malformed issuer fails closed", []string{"Container:list"}, []string{"container:list"}, authz.ErrInvalidExpression},
		{"platform-only grant on platform", []string{"environment:manage"}, []string{"environment:manage"}, nil},
	}
	for _, tc := range cases {
		err := authz.ValidatePermissionGrant(tc.issuer, tc.requested)
		if tc.want == nil {
			if err != nil {
				t.Errorf("%s: unexpected error %v", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
		var ve *authz.ValidationError
		if errors.As(err, &ve) && ve.Code == "" {
			t.Errorf("%s: missing field code", tc.name)
		}
	}

	// 角色分配/自我授予：不得高于操作者当前权限；同级/降级允许。
	actor := []string{"environment:read", "container:list", "container:read"}
	if err := authz.ValidateRoleAssignment(actor, []string{"container:list"}); err != nil {
		t.Fatalf("assign lower role: %v", err)
	}
	if err := authz.ValidateRoleAssignment(actor, actor); err != nil {
		t.Fatalf("assign equal role: %v", err)
	}
	if err := authz.ValidateRoleAssignment(actor, []string{"container:use"}); !errors.Is(err, authz.ErrPermissionEscalation) {
		t.Fatalf("self/role escalation error = %v, want ErrPermissionEscalation", err)
	}
	if err := authz.ValidateRoleAssignment([]string{"container:list"}, []string{"*"}); !errors.Is(err, authz.ErrPermissionEscalation) {
		t.Fatalf("wildcard assignment error = %v, want ErrPermissionEscalation", err)
	}
	if err := authz.ValidateRoleAssignment([]string{"*"}, []string{"*"}); err != nil {
		t.Fatalf("platform_admin assignment: %v", err)
	}
}

func TestValidationErrorConversion(t *testing.T) {
	_, err := authz.ValidateTeamPermissionList([]string{"container:list", "config:share"})
	var ve *authz.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %T, want *authz.ValidationError", err)
	}
	if ve.Index != 1 || ve.Permission != "config:share" || ve.Code != core.FieldNotAllowed {
		t.Fatalf("validation error = %+v", ve)
	}
	if !errors.Is(err, authz.ErrTeamForbiddenPermission) {
		t.Fatalf("unwrap error = %v", err)
	}
	fe := ve.FieldError("permissions")
	if fe.Field != "permissions" || fe.Code != core.FieldNotAllowed || fe.Message == "" {
		t.Fatalf("field error = %+v", fe)
	}
	if msg := err.Error(); msg == "" {
		t.Fatal("empty error message")
	}
}
