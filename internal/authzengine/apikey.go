package authzengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

// ErrAPIKeyInvalid 表示 API Key 状态或权限无法用于授权（不存在、已吊销、过期、
// scope/team 不一致、权限 JSON/表达式非法），按 fail-closed 处理。
var ErrAPIKeyInvalid = errors.New("authzengine: invalid api key")

// APIKeyFacts 是 API Key 主体的授权事实。Principal.Method=api_key 时 ActorID 为
// api_keys.id；provider 必须每次从当前数据库事实解析（不得跨请求缓存）。
type APIKeyFacts struct {
	ID          string
	OwnerUserID string
	Scope       authz.APIKeyScope
	TeamID      string
	Permissions []string
}

// APIKeyProvider 解析 API Key 主体的授权事实；默认实现直接读取 api_keys 表
// （含吊销/数据库时间过期判断与 JSON permissions 解析），#63 可注入扩展实现。
type APIKeyProvider interface {
	ResolveAPIKey(ctx context.Context, keyID string) (APIKeyFacts, error)
}

type storeAPIKeyProvider struct {
	db store.DB
}

// NewStoreAPIKeyProvider 返回直接读取 api_keys/users/teams/team_members 当前事实的
// APIKeyProvider；#63 组合根与 APIKeyAuthenticator 共用该实现，避免认证与授权语义分叉。
func NewStoreAPIKeyProvider(db store.DB) APIKeyProvider {
	return storeAPIKeyProvider{db: db}
}

func (p storeAPIKeyProvider) ResolveAPIKey(ctx context.Context, keyID string) (APIKeyFacts, error) {
	if p.db == nil {
		return APIKeyFacts{}, errors.New("authzengine: nil store")
	}
	expr := store.CurrentMillisExpr(p.db.Dialect())
	if expr == "" {
		return APIKeyFacts{}, store.ErrUnsupportedDialect
	}
	// 以数据库事实校验凭据有效性：未吊销、未过期、owner 活跃且未软删除；
	// 团队密钥还要求团队存在未软删除且 owner 仍为团队成员（安全基线 §4）。
	query := `SELECT k.scope, k.owner_user_id, k.team_id, k.permissions, k.revoked_at,
		COALESCE(k.revoked_reason, ''),
		CASE WHEN k.expires_at IS NULL OR k.expires_at > ` + expr + ` THEN 1 ELSE 0 END,
		CASE WHEN u.is_active = 1 AND u.deleted_at IS NULL THEN 1 ELSE 0 END,
		CASE WHEN t.id IS NOT NULL AND t.deleted_at IS NULL THEN 1 ELSE 0 END,
		CASE WHEN tm.user_id IS NOT NULL THEN 1 ELSE 0 END
		FROM api_keys k
		JOIN users u ON u.id = k.owner_user_id
		LEFT JOIN teams t ON t.id = k.team_id
		LEFT JOIN team_members tm ON tm.team_id = k.team_id AND tm.user_id = k.owner_user_id
		WHERE k.id = ?`
	var (
		scopeRaw      string
		ownerID       string
		teamID        sql.NullString
		permsRaw      string
		revoked       sql.NullInt64
		revokedReason string
		active        int64
		ownerActive   int64
		teamActive    int64
		teamMember    int64
	)
	err := p.db.QueryRow(ctx, query, keyID).Scan(
		&scopeRaw, &ownerID, &teamID, &permsRaw, &revoked, &revokedReason,
		&active, &ownerActive, &teamActive, &teamMember,
	)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return APIKeyFacts{}, ErrAPIKeyInvalid
		}
		return APIKeyFacts{}, err
	}
	if revoked.Valid || revokedReason != "" || active != 1 || ownerActive != 1 {
		return APIKeyFacts{}, ErrAPIKeyInvalid
	}
	scope := authz.APIKeyScope(scopeRaw)
	switch scope {
	case authz.APIKeyScopePersonal:
		if teamID.Valid && teamID.String != "" {
			return APIKeyFacts{}, ErrAPIKeyInvalid
		}
	case authz.APIKeyScopeTeam:
		if !teamID.Valid || teamID.String == "" || teamActive != 1 || teamMember != 1 {
			return APIKeyFacts{}, ErrAPIKeyInvalid
		}
	default:
		return APIKeyFacts{}, ErrAPIKeyInvalid
	}
	perms, err := parseAPIKeyPermissionsJSON(permsRaw)
	if err != nil {
		return APIKeyFacts{}, ErrAPIKeyInvalid
	}
	facts := APIKeyFacts{
		ID:          keyID,
		OwnerUserID: ownerID,
		Scope:       scope,
		Permissions: perms,
	}
	if teamID.Valid {
		facts.TeamID = teamID.String
	}
	return facts, nil
}

func parseAPIKeyPermissionsJSON(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, ErrAPIKeyInvalid
	}
	if trimmed == "[]" {
		return []string{}, nil
	}
	var perms []string
	if err := json.Unmarshal([]byte(trimmed), &perms); err != nil {
		return nil, ErrAPIKeyInvalid
	}
	if perms == nil {
		return nil, ErrAPIKeyInvalid
	}
	return perms, nil
}

type apiKeyState struct {
	id          string
	scope       authz.APIKeyScope
	teamID      string
	narrow      bool
	permissions map[string]struct{}
}

// normalizeAPIKeyFacts 校验并规范化密钥权限（fail-closed）：
//   - personal：permissions 可空（不额外收窄）；非空必须属于目录、无重复、不含 `*`；
//   - team：permissions 必须非空、团队可持有（无 `*`/平台专属/config:share/secret:share）；
//     有效权限在求值时再与签发人该团队当前权限及环境范围取交集。
func normalizeAPIKeyFacts(f APIKeyFacts) (*apiKeyState, error) {
	if f.ID == "" || f.OwnerUserID == "" {
		return nil, ErrAPIKeyInvalid
	}
	switch f.Scope {
	case authz.APIKeyScopePersonal:
		if f.TeamID != "" {
			return nil, ErrAPIKeyInvalid
		}
		if len(f.Permissions) == 0 {
			return &apiKeyState{id: f.ID, scope: f.Scope}, nil
		}
		normalized, err := authz.ValidatePermissionList(f.Permissions)
		if err != nil {
			return nil, ErrAPIKeyInvalid
		}
		set := make(map[string]struct{}, len(normalized))
		for _, p := range normalized {
			set[p] = struct{}{}
		}
		return &apiKeyState{id: f.ID, scope: f.Scope, narrow: true, permissions: set}, nil
	case authz.APIKeyScopeTeam:
		if f.TeamID == "" || len(f.Permissions) == 0 {
			return nil, ErrAPIKeyInvalid
		}
		normalized, err := authz.ValidateTeamPermissionList(f.Permissions)
		if err != nil {
			return nil, ErrAPIKeyInvalid
		}
		set := make(map[string]struct{}, len(normalized))
		for _, p := range normalized {
			set[p] = struct{}{}
		}
		return &apiKeyState{id: f.ID, scope: f.Scope, teamID: f.TeamID, narrow: true, permissions: set}, nil
	default:
		return nil, ErrAPIKeyInvalid
	}
}

func (k *apiKeyState) allowsAction(action string) bool {
	if k == nil || !k.narrow {
		return true
	}
	if action == authz.Wildcard {
		return false
	}
	_, ok := k.permissions[action]
	return ok
}

func apiKeyFromPrincipal(principal httpx.Principal) (string, bool) {
	if principal.Method != httpx.AuthMethodAPIKey || principal.ActorID == "" {
		return "", false
	}
	return principal.ActorID, true
}
