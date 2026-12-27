package authz

import (
	"github.com/imleafz/containix/internal/core"
)

// ScopeLevel 是环境范围级别表达式（安全基线 §5.3），与权限目录动作（Action）
// 属于互不转换的独立命名空间：级别只表示环境可见范围与页面/路由入口最小级别，
// 不授予任何角色动作；持有目录动作也不等于拥有环境范围。
type ScopeLevel string

const (
	// ScopeLevelRead 是只读环境范围级别。
	ScopeLevelRead ScopeLevel = "environment:read"
	// ScopeLevelUse 是使用环境范围级别（隐含 read）。
	ScopeLevelUse ScopeLevel = "environment:use"
	// ScopeLevelManage 是管理环境范围级别（隐含 read/use）；不授予平台专属的
	// environment:manage 目录动作。
	ScopeLevelManage ScopeLevel = "environment:manage"
)

var scopeLevelOrder = []ScopeLevel{ScopeLevelRead, ScopeLevelUse, ScopeLevelManage}

var scopeLevelRanks = map[ScopeLevel]int{
	ScopeLevelRead:   1,
	ScopeLevelUse:    2,
	ScopeLevelManage: 3,
}

// ParseScopeLevel 解析环境范围级别表达式；只接受 environment:read/use/manage。
// 目录动作（如 environment:list、container:read）不代表范围级别，一律拒绝。
func ParseScopeLevel(expression string) (ScopeLevel, error) {
	level := ScopeLevel(expression)
	if _, ok := scopeLevelRanks[level]; !ok {
		return "", &ValidationError{
			Index:      0,
			Permission: expression,
			Code:       core.FieldUnsupportedValue,
			Err:        ErrInvalidScopeLevel,
		}
	}
	return level, nil
}

// IsScopeLevel 报告表达式是否为合法环境范围级别。
func IsScopeLevel(expression string) bool {
	_, ok := scopeLevelRanks[ScopeLevel(expression)]
	return ok
}

// AllScopeLevels 返回按级别从低到高（read、use、manage）排列的全部范围级别。
func AllScopeLevels() []ScopeLevel {
	return append([]ScopeLevel(nil), scopeLevelOrder...)
}

// Valid 报告范围级别是否为三个合法值之一。
func (l ScopeLevel) Valid() bool {
	_, ok := scopeLevelRanks[l]
	return ok
}

// Rank 返回范围级别强度（read=1、use=2、manage=3）；非法值返回 0（fail-closed）。
func (l ScopeLevel) Rank() int {
	return scopeLevelRanks[l]
}

// Satisfies 报告当前授予的范围级别是否满足所需最小级别（高级别隐含低级别）；
// 任一方非法时返回 false（fail-closed）。
func (l ScopeLevel) Satisfies(required ScopeLevel) bool {
	grantedRank, ok := scopeLevelRanks[l]
	if !ok {
		return false
	}
	requiredRank, ok := scopeLevelRanks[required]
	if !ok {
		return false
	}
	return grantedRank >= requiredRank
}
