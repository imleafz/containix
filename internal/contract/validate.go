package contract

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/core"
)

// ResponseInput 是实际 HTTP 响应的最小输入（用于契约响应校验）。
type ResponseInput struct {
	Method      string
	Path        string // 具体请求路径或 OpenAPI 路径模板
	Status      int
	ContentType string
	Body        []byte
	Headers     http.Header
}

// ValidateEnvelope 按公共 SuccessEnvelope/ErrorEnvelope 与通用错误组件校验响应，
// 不绑定特定端点的 data Schema（供通用分页/批量/错误黄金测试复用）。
func (d *Document) ValidateEnvelope(in ResponseInput) error {
	var env core.Envelope
	if err := json.Unmarshal(in.Body, &env); err != nil {
		return fmt.Errorf("contract: invalid JSON body: %w", err)
	}
	component := "SuccessEnvelope"
	if !env.Success {
		component = "ErrorEnvelope"
	}
	schema, ok := d.Components.Schemas[component]
	if !ok {
		return fmt.Errorf("contract: missing component schema %s", component)
	}
	var value any
	if err := json.Unmarshal(in.Body, &value); err != nil {
		return err
	}
	if err := d.validateSchemaValue(schema, value, "$"); err != nil {
		return fmt.Errorf("contract: %w", err)
	}
	if in.Status >= 400 {
		resp, ok := d.Components.Responses[ErrorResponseName(in.Status)]
		if !ok {
			return fmt.Errorf("contract: missing common error response for %d", in.Status)
		}
		if err := d.validateHeaders(in, resp, env.Code); err != nil {
			return err
		}
		if in.Status == http.StatusUnprocessableEntity {
			vdata, ok := d.Components.Schemas["ValidationErrorData"]
			if !ok {
				return fmt.Errorf("contract: missing ValidationErrorData")
			}
			var data any
			raw, _ := json.Marshal(value)
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				return err
			}
			data = obj["data"]
			if err := d.validateSchemaValue(vdata, data, "$.data"); err != nil {
				return fmt.Errorf("contract: 422 ValidationErrorData: %w", err)
			}
		}
	} else if in.Headers.Get("X-Request-Id") == "" {
		return fmt.Errorf("contract: missing X-Request-Id header")
	}
	if err := env.Validate(); err != nil {
		return fmt.Errorf("contract: envelope: %w", err)
	}
	if in.Headers.Get("X-Request-Id") != "" && in.Headers.Get("X-Request-Id") != env.RequestID {
		return fmt.Errorf("contract: X-Request-Id differs from envelope request_id")
	}
	return validateEnvelopeStatus(env, in.Status)
}

// ValidateResponse 按生成的 OpenAPI 3.2 文档校验实际响应的状态、头与 JSON Schema。
// 纯 Go 标准库实现，不依赖网络或外部校验器（API 契约 §7.3）。
func (d *Document) ValidateResponse(in ResponseInput) error {
	if d == nil {
		return fmt.Errorf("contract: nil document")
	}
	op, ok := d.operationFor(in.Method, in.Path)
	if !ok {
		return fmt.Errorf("contract: no operation for %s %s", in.Method, in.Path)
	}
	resp, err := d.resolveResponse(op.Responses[fmt.Sprintf("%d", in.Status)])
	if err != nil {
		return fmt.Errorf("contract: %s %s status %d: %w", in.Method, in.Path, in.Status, err)
	}
	mediaType := normalizeMediaType(in.ContentType)
	var envelopeCode core.Code
	if !IsSCIMPath(in.Path) && len(in.Body) > 0 {
		var parsed core.Envelope
		if err := json.Unmarshal(in.Body, &parsed); err == nil {
			envelopeCode = parsed.Code
		}
	}
	if err := d.validateHeaders(in, resp, envelopeCode); err != nil {
		return err
	}
	if in.Method == http.MethodHead || in.Status == http.StatusNoContent || in.Status == 101 || in.Status == http.StatusNotModified {
		if len(strings.TrimSpace(string(in.Body))) > 0 {
			return fmt.Errorf("contract: %d/%s response must have no body", in.Status, in.Method)
		}
		return nil
	}
	if len(resp.Content) == 0 {
		return nil
	}
	spec, ok := resp.Content[mediaType]
	if !ok {
		// 允许服务端在 application/json 与 application/json; charset=utf-8 间取舍。
		for k, v := range resp.Content {
			if normalizeMediaType(k) == mediaType {
				spec = v
				ok = true
				break
			}
		}
	}
	if !ok {
		return fmt.Errorf("contract: unexpected content-type %q for %d (allowed: %s)", in.ContentType, in.Status, sortedMediaTypes(resp.Content))
	}
	if spec.ItemSchema != nil {
		if mediaType != "text/event-stream" {
			return fmt.Errorf("contract: itemSchema is only valid for text/event-stream")
		}
		return d.validateSSEItems(spec.ItemSchema, in.Body)
	}
	if spec.Schema == nil {
		return fmt.Errorf("contract: media type %q missing schema", mediaType)
	}
	var value any
	if err := json.Unmarshal(in.Body, &value); err != nil {
		return fmt.Errorf("contract: invalid JSON body: %w", err)
	}
	if err := d.validateSchemaValue(spec.Schema, value, "$"); err != nil {
		return fmt.Errorf("contract: %s %s status %d: %w", in.Method, in.Path, in.Status, err)
	}
	// 公共外壳与状态码/码值语义校验（SCIM RFC 7644 与下载流例外）。
	if IsSCIMPath(in.Path) || isDownloadSchema(spec.Schema) {
		return nil
	}
	var env core.Envelope
	if err := json.Unmarshal(in.Body, &env); err != nil {
		return err
	}
	if err := env.Validate(); err != nil {
		return fmt.Errorf("contract: envelope: %w", err)
	}
	if in.Headers.Get("X-Request-Id") != "" && in.Headers.Get("X-Request-Id") != env.RequestID {
		return fmt.Errorf("contract: X-Request-Id %q differs from envelope request_id %q", in.Headers.Get("X-Request-Id"), env.RequestID)
	}
	if err := validateEnvelopeStatus(env, in.Status); err != nil {
		return err
	}
	return nil
}

func (d *Document) operationFor(method, path string) (OperationSpec, bool) {
	methodKey := strings.ToLower(method)
	if ops, ok := d.Paths[path]; ok {
		op, ok := ops[methodKey]
		return op, ok
	}
	for template, ops := range d.Paths {
		if matchTemplate(template, path) {
			if op, ok := ops[methodKey]; ok {
				return op, true
			}
		}
	}
	return OperationSpec{}, false
}

func matchTemplate(template, path string) bool {
	tParts := strings.Split(strings.TrimPrefix(template, "/"), "/")
	pParts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(tParts) != len(pParts) {
		return false
	}
	for i, t := range tParts {
		if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
			if pParts[i] == "" {
				return false
			}
			continue
		}
		if t != pParts[i] {
			return false
		}
	}
	return true
}

func (d *Document) resolveResponse(raw any) (ResponseSpec, error) {
	switch v := raw.(type) {
	case ResponseSpec:
		return v, nil
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			name, ok := strings.CutPrefix(ref, "#/components/responses/")
			if !ok {
				return ResponseSpec{}, fmt.Errorf("invalid response $ref %q", ref)
			}
			resp, exists := d.Components.Responses[name]
			if !exists {
				return ResponseSpec{}, fmt.Errorf("unresolved response $ref %q", ref)
			}
			return resp, nil
		}
		var resp ResponseSpec
		data, err := json.Marshal(v)
		if err != nil {
			return ResponseSpec{}, err
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			return ResponseSpec{}, err
		}
		return resp, nil
	default:
		return ResponseSpec{}, fmt.Errorf("missing response definition")
	}
}

// isDownloadSchema 报告成功响应 Schema 是否为非外壳下载流（数组 JSON 或文本/CSV/NDJSON 字符串）。
// 下载端点按 API 契约 §3.1“下载/上传按端点”豁免通用 SuccessEnvelope 校验。
func isDownloadSchema(s Schema) bool {
	t, ok := s["type"].(string)
	return ok && (t == "array" || t == "string")
}

func (d *Document) validateHeaders(in ResponseInput, resp ResponseSpec, code core.Code) error {
	h := in.Headers
	if h == nil {
		h = make(http.Header)
	}
	if !IsSCIMPath(in.Path) {
		if h.Get("X-Request-Id") == "" {
			return fmt.Errorf("contract: missing X-Request-Id header")
		}
	}
	for name, raw := range resp.Headers {
		spec, err := d.resolveHeader(raw)
		if err != nil {
			return fmt.Errorf("contract: header %s: %w", name, err)
		}
		val := h.Get(name)
		if val == "" {
			if spec.Required || name == "Allow" && in.Status == http.StatusMethodNotAllowed ||
				name == "Retry-After" && requiresRetryAfter(code, in.Status) ||
				name == "WWW-Authenticate" && requiresBearerChallenge(in, d) {
				return fmt.Errorf("contract: missing required header %s for status %d", name, in.Status)
			}
			continue
		}
		if err := d.validateSchemaValue(spec.Schema, headerValue(val, spec.Schema), "header:"+name); err != nil {
			return fmt.Errorf("contract: header %s: %w", name, err)
		}
	}
	return nil
}

// requiresRetryAfter 按错误码与状态码判定是否必须携带整数秒 Retry-After（API 契约 §3.5）。
func requiresRetryAfter(code core.Code, status int) bool {
	switch code {
	case core.CodeRateLimitExceeded, core.CodeAgentUnavailable, core.CodeInternalForwardUnavailable:
		return true
	default:
		return status == http.StatusTooManyRequests
	}
}

func (d *Document) resolveHeader(raw any) (HeaderSpec, error) {
	switch v := raw.(type) {
	case HeaderSpec:
		return v, nil
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			name, ok := strings.CutPrefix(ref, "#/components/headers/")
			if !ok {
				return HeaderSpec{}, fmt.Errorf("invalid header $ref %q", ref)
			}
			spec, exists := d.Components.Headers[name]
			if !exists {
				return HeaderSpec{}, fmt.Errorf("unresolved header $ref %q", ref)
			}
			return spec, nil
		}
		var spec HeaderSpec
		data, err := json.Marshal(v)
		if err != nil {
			return HeaderSpec{}, err
		}
		if err := json.Unmarshal(data, &spec); err != nil {
			return HeaderSpec{}, err
		}
		return spec, nil
	default:
		return HeaderSpec{}, fmt.Errorf("invalid header definition")
	}
}

func requiresBearerChallenge(in ResponseInput, d *Document) bool {
	if in.Status != http.StatusUnauthorized {
		return false
	}
	op, ok := d.operationFor(in.Method, in.Path)
	if !ok {
		return false
	}
	for _, alt := range op.Security {
		for name := range alt {
			if name == "bearerApiKey" || name == "bearerMachine" || name == "bearerScim" {
				return true
			}
		}
	}
	return false
}

func validateEnvelopeStatus(env core.Envelope, status int) error {
	if env.Success {
		if status < 200 || status >= 300 {
			return fmt.Errorf("contract: success envelope with HTTP %d", status)
		}
		if env.Code == core.CodeBatchPartialFailure && status != http.StatusOK {
			return fmt.Errorf("contract: BATCH_PARTIAL_FAILURE requires HTTP 200")
		}
		return nil
	}
	code := core.Code(env.Code)
	if !code.IsKnown() || code.IsSuccess() {
		return fmt.Errorf("contract: unknown or success error code %q", env.Code)
	}
	if want := code.HTTPStatus(); want != status {
		return fmt.Errorf("contract: code %s requires HTTP %d, got %d", env.Code, want, status)
	}
	return nil
}

func (d *Document) validateSchemaValue(s Schema, value any, path string) error {
	if ref, ok := s["$ref"].(string); ok {
		name, ok := strings.CutPrefix(ref, "#/components/schemas/")
		if !ok {
			return fmt.Errorf("%s: invalid $ref %q", path, ref)
		}
		target, exists := d.Components.Schemas[name]
		if !exists {
			return fmt.Errorf("%s: unresolved $ref %q", path, ref)
		}
		return d.validateSchemaValue(target, value, path)
	}
	if allOf, ok := s["allOf"].([]any); ok {
		for i, sub := range allOf {
			m, ok := asSchemaMap(sub)
			if !ok {
				return fmt.Errorf("%s: allOf[%d] must be an object", path, i)
			}
			if err := d.validateSchemaValue(m, value, fmt.Sprintf("%s/allOf[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	}
	if t, ok := s["type"]; ok {
		if !matchesType(t, value) {
			return fmt.Errorf("%s: expected type %v, got %T", path, t, value)
		}
	}
	if enum, ok := anySlice(s["enum"]); ok {
		found := false
		for _, item := range enum {
			if jsonEqual(item, value) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value %v not in enum %v", path, value, enum)
		}
	}
	switch v := value.(type) {
	case map[string]any:
		if required, ok := stringSlice(s["required"]); ok {
			for _, name := range required {
				if _, exists := v[name]; !exists {
					return fmt.Errorf("%s: missing required property %q", path, name)
				}
			}
		}
		if props, ok := asSchemaMap(s["properties"]); ok {
			for name, raw := range props {
				if child, exists := v[name]; exists {
					m, ok := asSchemaMap(raw)
					if !ok {
						return fmt.Errorf("%s.%s: invalid property schema", path, name)
					}
					if err := d.validateSchemaValue(m, child, path+"."+name); err != nil {
						return err
					}
				}
			}
		}
		if addl, ok := s["additionalProperties"].(bool); ok && !addl {
			props, _ := asSchemaMap(s["properties"])
			for name := range v {
				if _, declared := props[name]; !declared {
					return fmt.Errorf("%s: unexpected property %q", path, name)
				}
			}
		}
	case []any:
		if minItems, ok := numberOf(s["minItems"]); ok && float64(len(v)) < minItems {
			return fmt.Errorf("%s: too few items (%d < %.0f)", path, len(v), minItems)
		}
		if maxItems, ok := numberOf(s["maxItems"]); ok && float64(len(v)) > maxItems {
			return fmt.Errorf("%s: too many items (%d > %.0f)", path, len(v), maxItems)
		}
		if items, ok := asSchemaMap(s["items"]); ok {
			for i, item := range v {
				if err := d.validateSchemaValue(items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	case string:
		if minLen, ok := numberOf(s["minLength"]); ok && float64(len([]rune(v))) < minLen {
			return fmt.Errorf("%s: string shorter than %.0f", path, minLen)
		}
		if maxLen, ok := numberOf(s["maxLength"]); ok && float64(len([]rune(v))) > maxLen {
			return fmt.Errorf("%s: string longer than %.0f", path, maxLen)
		}
		if pattern, ok := s["pattern"].(string); ok && pattern != "" {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("%s: invalid schema pattern: %w", path, err)
			}
			if !re.MatchString(v) {
				return fmt.Errorf("%s: %q does not match %s", path, v, pattern)
			}
		}
	case float64:
		if min, ok := numberOf(s["minimum"]); ok && v < min {
			return fmt.Errorf("%s: %.4f < minimum %.4f", path, v, min)
		}
		if max, ok := numberOf(s["maximum"]); ok && v > max {
			return fmt.Errorf("%s: %.4f > maximum %.4f", path, v, max)
		}
	}
	return nil
}

// validateSSEItems 按 WHATWG SSE 行语法解析每个事件（event/data/id），
// 并用 text/event-stream 的 itemSchema 校验解析后的事件对象。
func (d *Document) validateSSEItems(itemSchema Schema, body []byte) error {
	events := 0
	event := map[string]any{}
	dataLines := []string{}
	flush := func() error {
		if len(dataLines) == 0 {
			// 空行始终清空事件缓冲（即使该事件没有 data 行，也不污染下一事件）。
			event = map[string]any{}
			dataLines = nil
			return nil
		}
		events++
		if _, ok := event["event"]; !ok {
			event["event"] = "message"
		}
		event["data"] = strings.Join(dataLines, "\n")
		if err := d.validateSchemaValue(itemSchema, event, fmt.Sprintf("sse[%d]", events-1)); err != nil {
			return err
		}
		event = map[string]any{}
		dataLines = nil
		return nil
	}
	for _, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			event["event"] = value
		case "id":
			if !strings.ContainsRune(value, '\x00') {
				event["id"] = value
			}
		case "data":
			dataLines = append(dataLines, value)
		}
	}
	if err := flush(); err != nil {
		return err
	}
	if events == 0 && len(strings.TrimSpace(string(body))) > 0 {
		return fmt.Errorf("contract: text/event-stream body contains no data lines")
	}
	return nil
}

func anySlice(v any) ([]any, bool) {
	switch list := v.(type) {
	case []any:
		return list, true
	case []string:
		out := make([]any, len(list))
		for i, s := range list {
			out[i] = s
		}
		return out, true
	default:
		return nil, false
	}
}

func stringSlice(v any) ([]string, bool) {
	switch list := v.(type) {
	case []string:
		return list, true
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func matchesType(t any, value any) bool {
	if allowed, ok := stringSlice(t); ok {
		for _, item := range allowed {
			if matchesSingleType(item, value) {
				return true
			}
		}
		return false
	}
	return matchesSingleType(t, value)
}

func matchesSingleType(t any, value any) bool {
	name, ok := t.(string)
	if !ok {
		return false
	}
	switch name {
	case "null":
		return value == nil
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "integer":
		v, ok := value.(float64)
		return ok && math.Trunc(v) == v
	case "number":
		_, ok := value.(float64)
		return ok
	default:
		return false
	}
}

func asSchemaMap(v any) (Schema, bool) {
	switch m := v.(type) {
	case Schema:
		return m, true
	case map[string]any:
		return Schema(m), true
	default:
		return nil, false
	}
}

func headerValue(raw string, schema Schema) any {
	types := schema["type"]
	kind, _ := types.(string)
	if list, ok := types.([]any); ok && len(list) > 0 {
		for _, t := range list {
			if s, ok := t.(string); ok && s != "null" {
				kind = s
				break
			}
		}
	}
	switch kind {
	case "integer", "number":
		var num float64
		if _, err := fmt.Sscanf(raw, "%g", &num); err == nil {
			return num
		}
	case "boolean":
		if raw == "true" {
			return true
		}
		if raw == "false" {
			return false
		}
	}
	return raw
}

func numberOf(raw any) (float64, bool) {
	switch v := raw.(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	default:
		return 0, false
	}
}

func jsonEqual(a, b any) bool {
	if fa, ok := a.(float64); ok {
		fb, ok := b.(float64)
		return ok && fa == fb
	}
	return a == b
}

func normalizeMediaType(raw string) string {
	parts := strings.Split(raw, ";")
	media := strings.ToLower(strings.TrimSpace(parts[0]))
	if media == "" {
		return "application/octet-stream"
	}
	return media
}

func sortedMediaTypes(content map[string]MediaTypeSpec) string {
	keys := make([]string, 0, len(content))
	for k := range content {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}
