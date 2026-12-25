package core

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultLimit 是偏移/游标分页的默认每页条数。
	DefaultLimit = 50
	// MinLimit 是每页最小条数。
	MinLimit = 1
	// MaxLimit 是每页最大条数。
	MaxLimit = 200
	// MaxOffset 是 offset 单独允许的最大值（与 limit 共同受 MaxOffsetPlusLimit 约束）。
	MaxOffset = 10000
	// MaxOffsetPlusLimit 是偏移分页 offset+limit 的上界。
	MaxOffsetPlusLimit = 10000
	// MinCursorLength / MaxCursorLength 是不透明游标字符串长度边界。
	MinCursorLength = 1
	MaxCursorLength = 512
	// DefaultCursorTTL 是游标默认有效期（15 分钟）。
	DefaultCursorTTL = 15 * time.Minute
	// CursorTokenVersion 是不透明游标令牌载荷的版本前缀。
	CursorTokenVersion = 1
	// CursorSignatureBytes 是 HMAC-SHA256 游标签名的固定字节数。
	CursorSignatureBytes = 32
)

// ErrInvalidCursor 表示游标格式非法、篡改、过期或绑定不匹配；映射为 400 INVALID_CURSOR。
var ErrInvalidCursor = errors.New("core: invalid cursor")

// PaginationMode 是端点二选一的列表分页模式（API 契约 §4.1）。
type PaginationMode string

const (
	PaginationModeOffset PaginationMode = "offset"
	PaginationModeCursor PaginationMode = "cursor"
)

// OffsetPageRequest 是经校验的偏移分页请求参数。
type OffsetPageRequest struct {
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// OffsetPagination 是偏移分页响应 data.pagination 结构。
type OffsetPagination struct {
	Mode    PaginationMode `json:"mode"`
	Limit   int            `json:"limit"`
	Offset  int            `json:"offset"`
	Total   int            `json:"total"`
	HasMore bool           `json:"has_more"`
}

// CursorPagination 是游标分页响应 data.pagination 结构；无 total，next_cursor 可为 null。
type CursorPagination struct {
	Mode       PaginationMode `json:"mode"`
	Limit      int            `json:"limit"`
	NextCursor *string        `json:"next_cursor"`
	HasMore    bool           `json:"has_more"`
}

// NewOffsetPagination 从请求、过滤总数与当页条数计算响应分页信息。
func NewOffsetPagination(req OffsetPageRequest, total, itemCount int) OffsetPagination {
	return OffsetPagination{
		Mode:    PaginationModeOffset,
		Limit:   req.Limit,
		Offset:  req.Offset,
		Total:   total,
		HasMore: req.Offset+itemCount < total,
	}
}

// NewCursorPagination 从每页条数与下一页游标构造游标分页响应。
func NewCursorPagination(limit int, nextCursor string) CursorPagination {
	out := CursorPagination{Mode: PaginationModeCursor, Limit: limit}
	if nextCursor != "" {
		c := nextCursor
		out.NextCursor = &c
		out.HasMore = true
	}
	return out
}

// parseStrictInt 严格解析十进制整数：仅允许可选前导 '-'、无 '+'、无前导零、
// 无空白与尾随字符；整数溢出返回 overflow=true，归类为 out_of_range。
func parseStrictInt(raw string) (v int, overflow, valid bool) {
	if raw == "" {
		return 0, false, false
	}
	start := 0
	if raw[0] == '-' {
		start = 1
	}
	if start == len(raw) || raw == "-0" || (len(raw) > start+1 && raw[start] == '0') {
		return 0, false, false
	}
	for i := start; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false, false
		}
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, true, true
		}
		return 0, false, false
	}
	if n > math.MaxInt || n < math.MinInt {
		return 0, true, true
	}
	return int(n), false, true
}

// ParseLimit 解析 limit 查询参数（空字符串表示使用默认值）。
func ParseLimit(raw string) (int, []FieldError) {
	if raw == "" {
		return DefaultLimit, nil
	}
	v, overflow, valid := parseStrictInt(raw)
	if overflow || (valid && (v < MinLimit || v > MaxLimit)) {
		return 0, []FieldError{{Field: "limit", Code: FieldOutOfRange, Message: "must be between 1 and 200"}}
	}
	if !valid {
		return 0, []FieldError{{Field: "limit", Code: FieldInvalidFormat, Message: "must be an integer"}}
	}
	return v, nil
}

// ParseOffsetPage 解析并校验 limit/offset 查询参数，包含 offset+limit<=10000 约束。
// 使用减法比较避免 offset+limit 溢出绕过上界；所有越界（含溢出）归类为 offset/out_of_range。
func ParseOffsetPage(limitRaw, offsetRaw string) (OffsetPageRequest, []FieldError) {
	limit, errs := ParseLimit(limitRaw)
	offset := 0
	if offsetRaw != "" {
		v, overflow, valid := parseStrictInt(offsetRaw)
		switch {
		case overflow:
			errs = append(errs, FieldError{Field: "offset", Code: FieldOutOfRange, Message: "offset out of range"})
		case !valid:
			errs = append(errs, FieldError{Field: "offset", Code: FieldInvalidFormat, Message: "must be an integer"})
		case v < 0 || v > MaxOffset:
			errs = append(errs, FieldError{Field: "offset", Code: FieldOutOfRange, Message: "must be between 0 and 10000"})
		default:
			offset = v
		}
	}
	if len(errs) == 0 && offset > MaxOffsetPlusLimit-limit {
		errs = append(errs, FieldError{Field: "offset", Code: FieldOutOfRange, Message: "offset + limit must be <= 10000"})
	}
	return OffsetPageRequest{Limit: limit, Offset: offset}, NormalizeFieldErrors(errs)
}

// ValidateCursorFormat 校验不透明游标的 base64url 无填充格式与长度边界。
func ValidateCursorFormat(token string) error {
	if len(token) < MinCursorLength || len(token) > MaxCursorLength {
		return fmt.Errorf("%w: invalid length", ErrInvalidCursor)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		isB64URL := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_'
		if !isB64URL {
			return fmt.Errorf("%w: invalid base64url character", ErrInvalidCursor)
		}
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(token); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCursor, err)
	}
	return nil
}

// CursorPayload 是服务端签名游标中的载荷（不含秘密或敏感过滤值）。
type CursorPayload struct {
	LastID    string `json:"last_id"`
	SortKey   string `json:"sort_key,omitempty"`
	Binding   string `json:"binding"`
	ExpiresAt Millis `json:"expires_at"`
}

// CursorSigner 是 #62/#43 实现的 HMAC-SHA256 游标签名契约。
// 任何格式非法、签名不匹配、过期或绑定不一致必须返回 ErrInvalidCursor（400 INVALID_CURSOR）。
type CursorSigner interface {
	Sign(ctx context.Context, payload CursorPayload) (string, error)
	Verify(ctx context.Context, token string) (CursorPayload, error)
}

// CursorBinding 汇总游标签名必须绑定的服务端上下文（API 契约 §4.1）。
// 指纹由稳定主体（users.id / api_keys.id，绝不使用会话 ID 或令牌）、
// 授权范围、operationId、规范化过滤与排序、limit 组成。
type CursorBinding struct {
	PrincipalKind string // user | api_key
	PrincipalID   string
	Scope         string // 平台 / team_id / env_id 等规范化作用域选择器与可见范围摘要
	OperationID   string
	FilterDigest  string // 规范化过滤参数的 SHA-256 摘要
	SortDigest    string // 规范化排序参数的 SHA-256 摘要
	Limit         int
}

// Digest 返回绑定上下文的稳定 SHA-256 十六进制摘要。
func (b CursorBinding) Digest() string {
	canonical := strings.Join([]string{
		"containix-cursor-binding-v1",
		b.PrincipalKind, b.PrincipalID, b.Scope, b.OperationID,
		b.FilterDigest, b.SortDigest, strconv.Itoa(b.Limit),
	}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// EncodeCursorToken 将载荷与 HMAC-SHA256 签名编码为不透明 base64url 字符串（1..512 字符）。
// 签名算法与绑定校验由 CursorSigner 实现；本函数只负责线级令牌编码与签名长度校验。
func EncodeCursorToken(payload []byte, signature []byte) (string, error) {
	if len(payload) == 0 || len(signature) != CursorSignatureBytes {
		return "", fmt.Errorf("%w: invalid payload or HMAC-SHA256 signature length", ErrInvalidCursor)
	}
	raw := make([]byte, 0, 2+len(payload)+len(signature))
	raw = append(raw, CursorTokenVersion, 0)
	raw = append(raw, payload...)
	raw = append(raw, signature...)
	token := base64.RawURLEncoding.EncodeToString(raw)
	if err := ValidateCursorFormat(token); err != nil {
		return "", err
	}
	return token, nil
}

// DecodeCursorToken 严格解码不透明令牌为版本、载荷与签名，并进行格式/长度校验。
func DecodeCursorToken(token string) (version byte, payload, signature []byte, err error) {
	if err = ValidateCursorFormat(token); err != nil {
		return 0, nil, nil, err
	}
	raw, decErr := base64.RawURLEncoding.Strict().DecodeString(token)
	if decErr != nil || len(raw) < 2+1+CursorSignatureBytes || raw[0] != CursorTokenVersion || raw[1] != 0 {
		return 0, nil, nil, fmt.Errorf("%w: malformed or truncated token", ErrInvalidCursor)
	}
	// 签名固定为 32 字节（HMAC-SHA256），从末尾切分以允许载荷 JSON 中的任意字节。
	payload = raw[2 : len(raw)-CursorSignatureBytes]
	signature = raw[len(raw)-CursorSignatureBytes:]
	if len(payload) == 0 {
		return 0, nil, nil, fmt.Errorf("%w: empty payload", ErrInvalidCursor)
	}
	return raw[0], payload, signature, nil
}

// MarshalCursorPayload 序列化游标载荷；载荷不得包含秘密字段。
func MarshalCursorPayload(p CursorPayload) ([]byte, error) { return json.Marshal(p) }

// UnmarshalCursorPayload 反序列化游标载荷并校验过期时间。
func UnmarshalCursorPayload(data []byte, now Millis) (CursorPayload, error) {
	var p CursorPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return CursorPayload{}, fmt.Errorf("%w: %v", ErrInvalidCursor, err)
	}
	if p.LastID == "" || p.Binding == "" || p.ExpiresAt.IsZero() || p.ExpiresAt <= now {
		return CursorPayload{}, fmt.Errorf("%w: missing or expired payload", ErrInvalidCursor)
	}
	return p, nil
}
