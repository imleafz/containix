package authz

import (
	"errors"
	"fmt"
	"sort"

	"github.com/imleafz/containix/internal/core"
)

// APIKeyScope 是 API Key 作用域（安全基线 §4）。
type APIKeyScope string

const (
	// APIKeyScopePersonal 是个人密钥（permissions 可空=不收窄，非空=上限，不得含 `*`）。
	APIKeyScopePersonal APIKeyScope = "personal"
	// APIKeyScopeTeam 是团队密钥（permissions 必须非空、团队可持有动作且不超过签发人权限）。
	APIKeyScopeTeam APIKeyScope = "team"
)

// 权限表达式与防提权校验的稳定错误哨兵（均可被 errors.Is 匹配）。
var (
	// ErrInvalidExpression 表示表达式不符合 `resource:action` 语法。
	ErrInvalidExpression = errors.New("authz: invalid permission expression")
	// ErrUnknownPermission 表示表达式格式合法但不在静态权限目录中（fail-closed）。
	ErrUnknownPermission = errors.New("authz: unknown permission expression")
	// ErrWildcardNotAllowed 表示 `*` 被用于非内置 platform_admin 角色/API Key/表达式解析。
	ErrWildcardNotAllowed = errors.New("authz: wildcard is only allowed for built-in platform_admin")
	// ErrDuplicatePermission 表示权限集合包含重复表达式。
	ErrDuplicatePermission = errors.New("authz: duplicate permission expression")
	// ErrPlatformOnlyPermission 表示团队角色/团队 API Key 包含平台专属动作。
	ErrPlatformOnlyPermission = errors.New("authz: platform-only permission is not allowed for team roles or team API keys")
	// ErrTeamForbiddenPermission 表示团队角色/团队 API Key 包含仅平台通道可持有的动作
	// （config:share、secret:share）。
	ErrTeamForbiddenPermission = errors.New("authz: permission is only allowed for platform-channel roles")
	// ErrEmptyPermissions 表示团队 API Key 的 permissions 为空。
	ErrEmptyPermissions = errors.New("authz: team API key permissions must not be empty")
	// ErrPermissionEscalation 表示请求/授予的权限超过签发人当前有效权限（防提权/防自我提权）。
	ErrPermissionEscalation = errors.New("authz: requested permissions exceed issuer permissions")
	// ErrUnknownTemplate 表示角色模板键不在六个内置模板中。
	ErrUnknownTemplate = errors.New("authz: unknown built-in role template")
	// ErrTemplateMismatch 表示权限集合与内置模板展开结果不一致。
	ErrTemplateMismatch = errors.New("authz: permissions do not match built-in role template")
	// ErrInvalidScopeLevel 表示环境范围级别不是 environment:read/use/manage。
	ErrInvalidScopeLevel = errors.New("authz: invalid environment scope level")
	// ErrInvalidAPIKeyScope 表示 API Key 作用域不是 personal/team。
	ErrInvalidAPIKeyScope = errors.New("authz: invalid API key scope")
)

// ValidationError 描述单个权限表达式或权限集合校验失败，可映射为 422 字段错误。
// Unwrap 返回 Err* 哨兵之一；Index 为输入列表中的 0 基位置（单表达式解析/无位置时为 0，
// 集合级错误为 -1）。
type ValidationError struct {
	Index      int
	Permission string
	Code       core.FieldErrorCode
	Err        error
}

// Error 返回安全诊断文案（包含触发表达式，便于日志定位）。
func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	err := e.Err
	if err == nil {
		err = ErrInvalidExpression
	}
	if e.Permission != "" {
		return fmt.Sprintf("%s: %q", err.Error(), e.Permission)
	}
	return err.Error()
}

// Unwrap 返回底层 Err* 哨兵，支持 errors.Is/errors.As。
func (e *ValidationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// FieldError 转换为 API 契约 §3.3 的字段错误（Field 由调用方指定，如 permissions）。
func (e *ValidationError) FieldError(field string) core.FieldError {
	if e == nil {
		return core.FieldError{Field: field, Code: core.FieldInvalidFormat, Message: ErrInvalidExpression.Error()}
	}
	msg := ErrInvalidExpression.Error()
	if e.Err != nil {
		msg = e.Err.Error()
	}
	return core.FieldError{Field: field, Code: e.Code, Message: msg}
}

func atIndex(err error, index int) error {
	var validationErr *ValidationError
	if errors.As(err, &validationErr) && validationErr != nil {
		clone := *validationErr
		clone.Index = index
		return &clone
	}
	return err
}

// validateActionList 校验权限动作集合：逐项目录校验、无通配符、无重复，可选拒绝团队禁用动作；
// 返回按字典序排序的副本，不修改输入。
func validateActionList(permissions []string, teamContext bool) ([]string, error) {
	seen := make(map[string]struct{}, len(permissions))
	normalized := make([]string, 0, len(permissions))
	for i, expr := range permissions {
		action, err := ParseAction(expr)
		if err != nil {
			return nil, atIndex(err, i)
		}
		if _, duplicate := seen[string(action)]; duplicate {
			return nil, &ValidationError{
				Index:      i,
				Permission: expr,
				Code:       core.FieldDuplicate,
				Err:        ErrDuplicatePermission,
			}
		}
		seen[string(action)] = struct{}{}
		if teamContext {
			info := catalogByAction[action]
			if info.PlatformOnly {
				return nil, &ValidationError{
					Index:      i,
					Permission: expr,
					Code:       core.FieldNotAllowed,
					Err:        ErrPlatformOnlyPermission,
				}
			}
			if info.TeamForbidden {
				return nil, &ValidationError{
					Index:      i,
					Permission: expr,
					Code:       core.FieldNotAllowed,
					Err:        ErrTeamForbiddenPermission,
				}
			}
		}
		normalized = append(normalized, string(action))
	}
	sort.Strings(normalized)
	return normalized, nil
}

// ValidatePermissionList 校验权限表达式集合属于静态目录、无重复且不含 `*`；
// 用于自定义平台角色（可含平台专属动作与 config/secret 的 share）以及个人 API Key
// 的非空 permissions。团队写入路径必须使用团队校验函数。
func ValidatePermissionList(permissions []string) ([]string, error) {
	return validateActionList(permissions, false)
}

// ValidatePlatformRolePermissions 校验自定义平台角色权限集合（等价于
// ValidatePermissionList；内置 platform_admin 的 `*` 由模板展开校验）。
func ValidatePlatformRolePermissions(permissions []string) ([]string, error) {
	return ValidatePermissionList(permissions)
}

// ValidateTeamPermissionList 校验权限集合可在团队通道持有：属于静态目录、无重复、
// 不含 `*`、不含平台专属动作及 config:share/secret:share。
func ValidateTeamPermissionList(permissions []string) ([]string, error) {
	return validateActionList(permissions, true)
}

// ValidatePermissionGrant 校验 requested 是否被 issuer 的当前有效权限完整覆盖
// （防提权与自我提权）；issuer 含 `*` 时覆盖全部动作，requested 含 `*` 只有 issuer
// 也含 `*` 才允许；issuer 或 requested 含未知/畸形表达式时 fail-closed 返回错误。
func ValidatePermissionGrant(issuerPermissions, requestedPermissions []string) error {
	issuerActions := make(map[string]struct{}, len(issuerPermissions))
	issuerWildcard := false
	for i, expr := range issuerPermissions {
		if IsWildcard(expr) {
			issuerWildcard = true
			continue
		}
		action, err := ParseAction(expr)
		if err != nil {
			return atIndex(err, i)
		}
		issuerActions[string(action)] = struct{}{}
	}
	for i, expr := range requestedPermissions {
		if IsWildcard(expr) {
			if !issuerWildcard {
				return &ValidationError{
					Index:      i,
					Permission: expr,
					Code:       core.FieldNotAllowed,
					Err:        ErrPermissionEscalation,
				}
			}
			continue
		}
		action, err := ParseAction(expr)
		if err != nil {
			return atIndex(err, i)
		}
		if issuerWildcard {
			continue
		}
		if _, ok := issuerActions[string(action)]; !ok {
			return &ValidationError{
				Index:      i,
				Permission: expr,
				Code:       core.FieldNotAllowed,
				Err:        ErrPermissionEscalation,
			}
		}
	}
	return nil
}

// ValidateRoleAssignment 校验角色分配（含自我授予）不得高于操作者当前有效权限。
func ValidateRoleAssignment(actorPermissions, rolePermissions []string) error {
	return ValidatePermissionGrant(actorPermissions, rolePermissions)
}

// ValidateTeamRolePermissions 校验团队角色写入：权限集合满足团队限制且不超过签发人
// 在该团队当前有效权限（防提权）；返回按字典序排序的副本。空权限集合合法。
func ValidateTeamRolePermissions(permissions, issuerPermissions []string) ([]string, error) {
	normalized, err := ValidateTeamPermissionList(permissions)
	if err != nil {
		return nil, err
	}
	if err := ValidatePermissionGrant(issuerPermissions, normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}

// ValidateTeamAPIKeyPermissions 校验团队 API Key permissions：必须非空、满足团队限制
// （无 `*`/平台专属动作/config:share/secret:share）且不超过签发人该团队当前权限。
func ValidateTeamAPIKeyPermissions(permissions, issuerPermissions []string) ([]string, error) {
	if len(permissions) == 0 {
		return nil, &ValidationError{
			Index: -1,
			Code:  core.FieldRequired,
			Err:   ErrEmptyPermissions,
		}
	}
	normalized, err := ValidateTeamPermissionList(permissions)
	if err != nil {
		return nil, err
	}
	if err := ValidatePermissionGrant(issuerPermissions, normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}

// ValidateAPIKeyPermissions 按 API Key 作用域校验 permissions：
//   - personal：可为空（不收窄）；非空时必须属于静态目录、无重复且不含 `*`
//     （有效权限由运行时与 owner 实时权限取交集，因此不要求预先为 owner 子集）；
//   - team：必须非空、团队可持有且不超过签发人该团队当前权限。
func ValidateAPIKeyPermissions(scope APIKeyScope, permissions, issuerPermissions []string) ([]string, error) {
	switch scope {
	case APIKeyScopePersonal:
		return ValidatePermissionList(permissions)
	case APIKeyScopeTeam:
		return ValidateTeamAPIKeyPermissions(permissions, issuerPermissions)
	default:
		return nil, &ValidationError{
			Index:      -1,
			Permission: string(scope),
			Code:       core.FieldUnsupportedValue,
			Err:        ErrInvalidAPIKeyScope,
		}
	}
}
