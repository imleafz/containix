package ratelimit

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/httpx"
)

// MaxAuthBodyBytes 是公开认证端点预提取账号标识时的有界读取上限（64 KiB，
// 与认证端点请求体上限一致；安全基线第 9 节）。
const MaxAuthBodyBytes int64 = 64 << 10

// replayReadCloser 将已预读的前缀与原始剩余 body 重新拼接，保证认证 handler
// 读取到的请求体与预提取前完全一致（包括超限体由 handler 自己返回 413）。
type replayReadCloser struct {
	io.Reader
	closer io.Closer
}

func (b *replayReadCloser) Close() error {
	if b.closer != nil {
		return b.closer.Close()
	}
	return nil
}

// readBoundedBodyRestore 有界读取请求体并恢复 r.Body；超过上限或读取错误时
// 返回 ok=false（不创建账号桶），但始终恢复已读内容与剩余流。
func readBoundedBodyRestore(r *http.Request, limit int64) ([]byte, bool) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return nil, false
	}
	orig := r.Body
	reader := &io.LimitedReader{R: orig, N: limit + 1}
	buf, err := io.ReadAll(reader)
	r.Body = &replayReadCloser{
		Reader: io.MultiReader(bytes.NewReader(buf), orig),
		closer: orig,
	}
	if err != nil || int64(len(buf)) > limit {
		return nil, false
	}
	return buf, true
}

// authEmailPayload 与认证 handler 的请求结构体保持相同的 JSON 字段匹配语义：
// encoding/json 对 struct tag "email" 大小写不敏感匹配（EMAIL/Email/eMaIl 等），
// 重复键按文档顺序后写覆盖前值。仅用于只读取 email，不尝试替代 handler 的严格
// 已知字段/类型校验。
type authEmailPayload struct {
	Email string `json:"email"`
}

// authAccountKeyFromRequest 在阶段一预认证限流中为公开认证端点有界提取并校验
// 账号标识（仅 JSON/form 的 email 字段；提取到的标识本身通过 UTF-8、长度与严格
// 格式校验后返回归一化邮箱的哈希键）。缺省/超长/非 UTF-8/畸形标识不创建账号桶；
// 其他字段中的非法 UTF-8 按 handler 的 encoding/json 行为（替换为 U+FFFD 后继续
// 解析）处理，不阻止合法 email 建立账号桶。
func authAccountKeyFromRequest(r *http.Request) (string, bool) {
	if r == nil || r.Body == nil || r.Body == http.NoBody || !httpx.IsUnsafeMethod(r.Method) {
		return "", false
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return "", false
	}
	mediaType = strings.ToLower(mediaType)
	if mediaType != "application/json" && mediaType != "application/x-www-form-urlencoded" {
		return "", false
	}
	// Content-Length 已知超限时无需读取；handler 将按认证端点 64 KiB 上限返回 413。
	if r.ContentLength > MaxAuthBodyBytes {
		return "", false
	}
	body, ok := readBoundedBodyRestore(r, MaxAuthBodyBytes)
	if !ok || len(body) == 0 {
		return "", false
	}

	var rawEmail string
	switch mediaType {
	case "application/json":
		var payload authEmailPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			return "", false
		}
		rawEmail = payload.Email
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return "", false
		}
		// 与 net/http Request.PostFormValue/FormValue（取首个值）保持一致。
		rawEmail = values.Get("email")
	}
	if !utf8.ValidString(rawEmail) {
		return "", false
	}
	normalized, ok := normalizeEmail(rawEmail)
	if !ok {
		return "", false
	}
	return accountBucketKey("email", normalized), true
}

// normalizeEmail 与 internal/identity.NormalizeEmail 保持一致的严格 ASCII 邮箱
// 归一化规则（去首尾空白、转小写、≤254 字节、单 @、本地段/域名格式校验）。
// 仅用于决定是否创建账号桶，不替代 handler 的输入校验。
func normalizeEmail(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 254 {
		return "", false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c < 0x21 || c > 0x7e {
			return "", false
		}
	}
	at := strings.IndexByte(trimmed, '@')
	if at <= 0 || at != strings.LastIndexByte(trimmed, '@') || at == len(trimmed)-1 {
		return "", false
	}
	local := strings.ToLower(trimmed[:at])
	domain := strings.ToLower(trimmed[at+1:])
	if len(local) == 0 || len(local) > 64 || len(domain) == 0 || len(domain) > 253 {
		return "", false
	}
	if local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return "", false
	}
	for i := 0; i < len(local); i++ {
		if !isEmailLocalByte(local[i]) {
			return "", false
		}
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	normalized := local + "@" + domain
	if len(normalized) > 254 {
		return "", false
	}
	return normalized, true
}

func isEmailLocalByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '.', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~':
		return true
	default:
		return false
	}
}
