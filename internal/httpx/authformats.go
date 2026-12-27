package httpx

import (
	"encoding/base64"
	"net/http"
	"strings"
)

const tokenBase64URLTailLen = 43

// ParseBearerToken 解析单一 Authorization: Bearer <token> 头。
// scheme 大小写不敏感（Bearer/bearer/BEARER），scheme 与 token 之间必须恰好一个空格；
// 缺失、多个 Authorization 头、空 token、非 Bearer scheme 或畸形分隔均返回 false。
func ParseBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	raw := values[0]
	if len(raw) < 7 || !strings.EqualFold(raw[:6], "Bearer") || raw[6] != ' ' {
		return "", false
	}
	token := raw[7:]
	if token == "" {
		return "", false
	}
	for _, rn := range token {
		if rn <= 0x20 || rn == 0x7f {
			return "", false
		}
	}
	return token, true
}

// IsValidAPIKeyToken 报告 token 是否为 API Key 明文格式：cnx_ + 32 字节 base64url。
func IsValidAPIKeyToken(token string) bool {
	return validTokenFormat(token, "cnx_")
}

// IsValidMachineToken 报告 token 是否为节点凭据（cnxn_）或 SCIM token（cnxt_）格式。
func IsValidMachineToken(token string) bool {
	return validTokenFormat(token, "cnxn_") || validTokenFormat(token, "cnxt_")
}

// IsValidSessionToken 报告 token 是否为会话 Cookie 令牌格式：cnxs_ + 32 字节 base64url。
func IsValidSessionToken(token string) bool {
	return validTokenFormat(token, "cnxs_")
}

// IsValidChallengeToken 报告 token 是否为 MFA 预认证挑战令牌格式：cnxc_ + 32 字节 base64url。
func IsValidChallengeToken(token string) bool {
	return validTokenFormat(token, "cnxc_")
}

func validTokenFormat(token, prefix string) bool {
	if len(token) != len(prefix)+tokenBase64URLTailLen || !strings.HasPrefix(token, prefix) {
		return false
	}
	tail := token[len(prefix):]
	decoded, err := base64.RawURLEncoding.DecodeString(tail)
	if err != nil || len(decoded) != 32 {
		return false
	}
	// 拒绝 non-canonical 尾段（非零填充位）：重新编码必须与原文一致，否则不算格式合法。
	return base64.RawURLEncoding.EncodeToString(decoded) == tail
}

// SingleHeaderNonEmpty 返回单一非空头的值（用于内部令牌等头凭据的存在性/格式判定）。
func SingleHeaderNonEmpty(r *http.Request, name string) (string, bool) {
	if r == nil {
		return "", false
	}
	values := r.Header.Values(name)
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", false
	}
	return values[0], true
}
