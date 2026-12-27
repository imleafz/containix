// Package authzadmin 实现团队、角色、环境授权、环境标签、限时例外与对象归属/
// 共享的页面与 JSON API 共用 service 层。
//
// 规则事实源为 docs/zh-CN/specs/security-baseline.md（§5.3–5.6/§6）、ADR 0017、
// 数据模型（schema 的 teams/team_members/roles/role_permissions/user_roles/
// environment_grants/environment_grant_exceptions/environment_tags/object_ownership/
// object_shares）与 API 契约。所有授权判定复用 internal/authzengine 逐请求上下文；
// 业务变更与审计在单一事务中提交（fail-closed），SQLite 单连接下拒绝审计在事务外写入。
package authzadmin

import (
	"github.com/imleafz/containix/internal/core"
)

// Team 是团队公开视图（不包含其他租户数据）。
type Team struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	CreatedAt   core.Millis `json:"created_at"`
	UpdatedAt   core.Millis `json:"updated_at"`
	DeletedAt   core.Millis `json:"deleted_at"`
}

// TeamListData 是 GET /api/v1/teams 的 data。
type TeamListData struct {
	Items      []Team                `json:"items"`
	Pagination core.OffsetPagination `json:"pagination"`
}

// TeamMember 是团队成员关系与团队角色分配视图。
type TeamMember struct {
	UserID             string      `json:"user_id"`
	Email              string      `json:"email"`
	DisplayName        string      `json:"display_name"`
	Role               string      `json:"role"`
	Source             string      `json:"source"`
	IdentityProviderID *string     `json:"identity_provider_id"`
	Roles              []Role      `json:"roles"`
	CreatedAt          core.Millis `json:"created_at"`
	UpdatedAt          core.Millis `json:"updated_at"`
}

// TeamDetail 是 GET /api/v1/teams/{id} 的 data（包含成员列表）。
type TeamDetail struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	CreatedAt   core.Millis  `json:"created_at"`
	UpdatedAt   core.Millis  `json:"updated_at"`
	DeletedAt   core.Millis  `json:"deleted_at"`
	Members     []TeamMember `json:"members"`
}

// Role 是角色（内置模板角色或自定义角色）及其权限表达式公开视图。
type Role struct {
	ID          string      `json:"id"`
	TeamID      *string     `json:"team_id"`
	TemplateKey string      `json:"template_key"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	IsBuiltin   bool        `json:"is_builtin"`
	Permissions []string    `json:"permissions"`
	CreatedAt   core.Millis `json:"created_at"`
	UpdatedAt   core.Millis `json:"updated_at"`
}

// RoleListData 是 GET /api/v1/roles 的 data。
type RoleListData struct {
	Items      []Role                `json:"items"`
	Pagination core.OffsetPagination `json:"pagination"`
}

// EnvironmentGrant 是环境授权边视图。
type EnvironmentGrant struct {
	ID          string      `json:"id"`
	EnvID       string      `json:"env_id"`
	SubjectType string      `json:"subject_type"`
	SubjectID   string      `json:"subject_id"`
	Permission  string      `json:"permission"`
	GrantedBy   *string     `json:"granted_by"`
	CreatedAt   core.Millis `json:"created_at"`
	UpdatedAt   core.Millis `json:"updated_at"`
}

// EnvironmentGrantListData 是 GET /api/v1/environments/{envId}/grants 的 data。
type EnvironmentGrantListData struct {
	Items      []EnvironmentGrant    `json:"items"`
	Pagination core.OffsetPagination `json:"pagination"`
}

// EnvironmentGrantException 是环境限时例外视图（包含已撤销与已过期行）。
type EnvironmentGrantException struct {
	ID          string      `json:"id"`
	EnvID       string      `json:"env_id"`
	SubjectType string      `json:"subject_type"`
	SubjectID   string      `json:"subject_id"`
	Permission  string      `json:"permission"`
	Reason      string      `json:"reason"`
	ExpiresAt   core.Millis `json:"expires_at"`
	GrantedBy   *string     `json:"granted_by"`
	RevokedAt   core.Millis `json:"revoked_at"`
	RevokedBy   *string     `json:"revoked_by"`
	CreatedAt   core.Millis `json:"created_at"`
	UpdatedAt   core.Millis `json:"updated_at"`
}

// EnvironmentGrantExceptionListData 是 GET /api/v1/environments/{envId}/exceptions 的 data。
type EnvironmentGrantExceptionListData struct {
	Items      []EnvironmentGrantException `json:"items"`
	Pagination core.OffsetPagination       `json:"pagination"`
}

// EnvironmentTags 是 GET/PUT /api/v1/environments/{envId}/tags 的 data。
type EnvironmentTags struct {
	EnvID string   `json:"env_id"`
	Tags  []string `json:"tags"`
}

// GrantBatchItem 是标签批量授权结果中单个环境的处理结果（id 为环境 ID）。
type GrantBatchItem struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	GrantID string `json:"grant_id,omitempty"`
}

// BatchSummary 是批量操作摘要。
type BatchSummary struct {
	Total     int `json:"total"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
}

// EnvironmentGrantBatchData 是 POST /api/v1/environments/{envId}/grants/batch 的 data。
type EnvironmentGrantBatchData struct {
	Items   []GrantBatchItem `json:"items"`
	Summary BatchSummary     `json:"summary"`
}

// ObjectOwnership 是对象归属唯一事实源视图。
type ObjectOwnership struct {
	EnvID      string      `json:"env_id"`
	ObjectKind string      `json:"object_kind"`
	ObjectID   string      `json:"object_id"`
	OwnerType  string      `json:"owner_type"`
	OwnerID    string      `json:"owner_id"`
	ClaimedBy  *string     `json:"claimed_by"`
	ClaimedAt  core.Millis `json:"claimed_at"`
	LastSeenAt core.Millis `json:"last_seen_at"`
	CreatedAt  core.Millis `json:"created_at"`
	UpdatedAt  core.Millis `json:"updated_at"`
}

// ObjectShare 是对象引用共享视图（permission 恒为 reference）。
type ObjectShare struct {
	ID          string      `json:"id"`
	EnvID       string      `json:"env_id"`
	ObjectKind  string      `json:"object_kind"`
	ObjectID    string      `json:"object_id"`
	GranteeType string      `json:"grantee_type"`
	GranteeID   string      `json:"grantee_id"`
	Permission  string      `json:"permission"`
	GrantedBy   *string     `json:"granted_by"`
	CreatedAt   core.Millis `json:"created_at"`
}

// ObjectShareListData 是 GET /api/v1/docker/{envId}/objects/{kind}/{objectId}/shares 的 data。
type ObjectShareListData struct {
	Items      []ObjectShare         `json:"items"`
	Pagination core.OffsetPagination `json:"pagination"`
}

// CreateTeamInput 是创建团队输入。
type CreateTeamInput struct {
	Name        string
	Description string
}

// UpdateTeamInput 是部分更新团队输入；nil 表示字段未提供。
type UpdateTeamInput struct {
	Name        *string
	Description *string
	IfMatch     *string
}

// AddTeamMemberInput 是添加团队成员输入；RoleIDs 为 nil 时按成员角色默认分配。
type AddTeamMemberInput struct {
	UserID  string
	Role    string
	RoleIDs *[]string
}

// UpdateTeamMemberInput 是更新团队成员输入；nil 表示字段未提供。
type UpdateTeamMemberInput struct {
	Role    *string
	RoleIDs *[]string
}

// CreateRoleInput 是创建自定义角色输入（TeamID 为 nil 时创建平台自定义角色）。
type CreateRoleInput struct {
	TeamID      *string
	Name        string
	Description string
	Permissions []string
}

// UpdateRoleInput 是部分更新自定义角色输入。
type UpdateRoleInput struct {
	Name        *string
	Description *string
	Permissions *[]string
	IfMatch     *string
}

// CreateGrantInput 是创建环境授权边输入。
type CreateGrantInput struct {
	SubjectType string
	SubjectID   string
	Permission  string
}

// BatchGrantsInput 是按环境标签批量物化/撤销授权边输入。
type BatchGrantsInput struct {
	Tags        []string
	Tag         string
	SubjectType string
	SubjectID   string
	Permission  string
	Action      string
}

// CreateExceptionInput 是创建环境限时例外输入。
type CreateExceptionInput struct {
	SubjectType string
	SubjectID   string
	Permission  string
	Reason      string
	ExpiresAt   core.Millis
}

// PutTagsInput 是替换环境标签输入；IfMatch 为当前强 ETag（必填，由 handler 解析）。
type PutTagsInput struct {
	Tags    []string
	IfMatch *string
}

// ClaimObjectInput 是对象认领/转移输入；OwnerType/OwnerID 为空时默认归属操作者用户。
type ClaimObjectInput struct {
	OwnerType *string
	OwnerID   *string
}

// CreateShareInput 是创建对象引用共享输入。
type CreateShareInput struct {
	GranteeType string
	GranteeID   string
	Permission  string
}
