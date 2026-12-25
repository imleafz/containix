package fakedocker

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func newJSONEncoder(w io.Writer) *json.Encoder {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc
}

func queryBool(r *http.Request, key string, def bool) bool {
	raw, ok := r.URL.Query()[key]
	if !ok || len(raw) == 0 {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(raw[0])) {
	case "1", "true", "yes":
		return true
	case "0", "false", "no", "":
		return false
	default:
		return def
	}
}

// parseFilters 兼容 Docker 两种 filters 编码：
//
//	{"label":["a=b"]} 与 {"label":{"a=b":true}}；值也允许单个字符串。
func parseFilters(raw string) (map[string][]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("invalid filters JSON")
	}
	out := make(map[string][]string, len(doc))
	for key, val := range doc {
		switch v := val.(type) {
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					out[key] = append(out[key], s)
				}
			}
		case map[string]any:
			for item, enabled := range v {
				if b, ok := enabled.(bool); !ok || b {
					out[key] = append(out[key], item)
				}
			}
		case string:
			out[key] = append(out[key], v)
		default:
			return nil, fmt.Errorf("invalid filters value for %q", key)
		}
	}
	return out, nil
}

// matchFilters 实现 Docker 过滤语义：同 key 多个值 OR，不同 key 之间 AND。
// 未在 match 中处理的 key 视为不匹配（避免静默忽略过滤条件）。
func matchFilters(filters map[string][]string, match func(key, value string) bool) bool {
	for key, values := range filters {
		if len(values) == 0 {
			continue
		}
		any := false
		for _, value := range values {
			if match(key, value) {
				any = true
				break
			}
		}
		if !any {
			return false
		}
	}
	return true
}

// parseQueryForm 解析查询字符串（用于 /networks/{id}/connect 等同时支持 JSON 体）。
