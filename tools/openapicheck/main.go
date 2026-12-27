// 命令 tools/openapicheck：纯 Go 标准库实现 API 契约 §7.2 全部失败条件检查。
//
// 失败条件（非零退出并输出可定位差异）：
//  1. 重新生成的内存文档与 docs/openapi/openapi-v1.json 字节不一致（含缺失/多余文件）；
//  2. OpenAPI 3.2 结构非法（版本/方言/info.version/operationId/路径参数/$ref/响应内容/媒体类型/SSE itemSchema/3.0 遗留关键字）；
//  3. 路由注册表公开面与 OpenAPI 操作非双向一一对应；
//  4. security、x-containix-* 与 RouteMeta / 契约描述符不一致（含 SCIM 分页扩展）；
//  5. 错误响应不符合通用 ErrorEnvelope / ValidationErrorData（SCIM 按 RFC 7644 例外）；
//  6. handler 依赖边界（internal/api、internal/web、internal/server 不直接导入 store/driver/authz/authzengine 或内联 SQL）。
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
)

const defaultFile = "docs/openapi/openapi-v1.json"

var (
	semverPattern      = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	pathParamPattern   = regexp.MustCompile(`\{([a-zA-Z][a-zA-Z0-9_]*)\}`)
	allowedHTTPMethods = map[string]bool{
		"get": true, "head": true, "post": true, "put": true, "patch": true, "delete": true,
	}
	legacySchemaKeywords = []string{"nullable", "x-nullable", "swagger", "definitions"}
)

func main() {
	file := flag.String("file", defaultFile, "OpenAPI 生成物路径")
	root := flag.String("root", ".", "仓库根目录（用于 handler 依赖边界检查）")
	flag.Parse()

	routes, err := productionRoutes()
	if err != nil {
		fail("load production routes: %v", err)
	}
	generated, err := contract.BuildDocument(routes)
	if err != nil {
		fail("build expected OpenAPI document: %v", err)
	}
	fileBytes, err := os.ReadFile(*file)
	if err != nil {
		fail("read %s: %v", *file, err)
	}
	problems := Check(generated, fileBytes, routes)
	problems = append(problems, contract.CheckHandlerBoundaries(*root)...)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(os.Stderr, "openapicheck: %s\n", p)
		}
		fmt.Fprintf(os.Stderr, "openapicheck: %d problem(s) found\n", len(problems))
		os.Exit(1)
	}
	fmt.Printf("openapicheck: %s matches Go contract (%d bytes, %d openapi routes, %d total routes)\n",
		*file, len(fileBytes), countOpenAPIRoutes(routes), len(routes))
}

func productionRoutes() ([]httpx.RouteMeta, error) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := server.RegisterAPIRoutes(reg); err != nil {
		return nil, err
	}
	return reg.Snapshot(), nil
}

// Check 执行 §7.2 全部检查（漂移 + 静态结构 + 双向路由 + 元数据/安全一致 + 错误组件）。
func Check(generated, fileBytes []byte, routes []httpx.RouteMeta) []string {
	problems := CheckDrift(generated, fileBytes)
	problems = append(problems, CheckDocument(fileBytes, routes)...)
	return problems
}

// CheckDrift 检查生成物与内存生成文档逐字节一致，并定位首个差异行。
func CheckDrift(generated, fileBytes []byte) []string {
	if bytes.Equal(generated, fileBytes) {
		return nil
	}
	glines := strings.Split(string(generated), "\n")
	flines := strings.Split(string(fileBytes), "\n")
	for i := 0; i < len(glines) || i < len(flines); i++ {
		var g, f string
		if i < len(glines) {
			g = glines[i]
		} else {
			g = "<missing>"
		}
		if i < len(flines) {
			f = flines[i]
		} else {
			f = "<missing>"
		}
		if g != f {
			return []string{fmt.Sprintf("drift at line %d: expected %q, file has %q (run `mise run openapi-generate`)", i+1, g, f)}
		}
	}
	return []string{"drift: byte mismatch"}
}

// CheckDocument 对指定生成物执行 §7.2 条件 2–5。
func CheckDocument(fileBytes []byte, routes []httpx.RouteMeta) []string {
	var problems []string
	problems = append(problems, checkDuplicateJSONKeys(fileBytes)...)
	var doc map[string]any
	if err := json.Unmarshal(fileBytes, &doc); err != nil {
		return append(problems, fmt.Sprintf("invalid JSON: %v", err))
	}
	problems = append(problems, checkStructure(doc)...)
	problems = append(problems, checkRouteConsistency(doc, routes)...)
	problems = append(problems, checkExtensionsAndSecurity(doc, routes)...)
	problems = append(problems, checkErrorResponses(doc)...)
	return problems
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func checkStructure(doc map[string]any) []string {
	var problems []string
	if doc["openapi"] != contract.OpenAPIVersion {
		problems = append(problems, fmt.Sprintf("openapi = %v, want %q", doc["openapi"], contract.OpenAPIVersion))
	}
	if doc["jsonSchemaDialect"] != contract.JSONSchemaDialect {
		problems = append(problems, fmt.Sprintf("jsonSchemaDialect = %v, want %q", doc["jsonSchemaDialect"], contract.JSONSchemaDialect))
	}
	info, ok := asMap(doc["info"])
	if !ok {
		problems = append(problems, "missing info object")
	} else {
		version, _ := info["version"].(string)
		if !semverPattern.MatchString(version) || version != contract.ContractInfoVersion {
			problems = append(problems, fmt.Sprintf("info.version = %q, want %q", version, contract.ContractInfoVersion))
		}
		if title, _ := info["title"].(string); title == "" {
			problems = append(problems, "info.title is required")
		}
	}
	servers, ok := doc["servers"].([]any)
	if !ok || len(servers) == 0 {
		problems = append(problems, "servers must be a non-empty array")
	}
	components, ok := asMap(doc["components"])
	if !ok {
		problems = append(problems, "missing components object")
		components = map[string]any{}
	}
	problems = append(problems, checkRequiredComponents(components)...)
	problems = append(problems, checkRefs(doc)...)
	problems = append(problems, checkLegacyKeywords(doc)...)

	paths, ok := asMap(doc["paths"])
	if !ok || len(paths) == 0 {
		problems = append(problems, "paths must be a non-empty object")
		return problems
	}
	seenOpIDs := map[string]string{}
	pathKeys := sortedKeys(paths)
	for _, path := range pathKeys {
		ops, ok := asMap(paths[path])
		if !ok {
			problems = append(problems, fmt.Sprintf("paths[%q] must be an object", path))
			continue
		}
		templateParams, dupParam := pathTemplateParams(path)
		if dupParam {
			problems = append(problems, fmt.Sprintf("path %q has duplicate template parameter", path))
		}
		if len(templateParams) == 0 && strings.Contains(path, "{") {
			problems = append(problems, fmt.Sprintf("path %q has malformed template parameter", path))
		}
		for _, method := range sortedKeys(ops) {
			if !allowedHTTPMethods[method] {
				problems = append(problems, fmt.Sprintf("unsupported method %s in %s", method, path))
				continue
			}
			op, ok := asMap(ops[method])
			if !ok {
				problems = append(problems, fmt.Sprintf("%s %s must be an object", method, path))
				continue
			}
			opID, _ := op["operationId"].(string)
			if opID == "" {
				problems = append(problems, fmt.Sprintf("%s %s missing operationId", method, path))
			} else if prev, dup := seenOpIDs[opID]; dup {
				problems = append(problems, fmt.Sprintf("duplicate operationId %q in %s %s and %s", opID, prev, method, path))
			} else {
				seenOpIDs[opID] = method + " " + path
			}
			problems = append(problems, checkParameters(method, path, op, templateParams)...)
			problems = append(problems, checkResponsesContent(method, path, op, doc)...)
			if _, ok := op["security"].([]any); !ok {
				problems = append(problems, fmt.Sprintf("%s %s missing security array", method, path))
			}
		}
	}
	return problems
}

func checkRequiredComponents(components map[string]any) []string {
	var problems []string
	requiredSchemas := []string{
		"SuccessEnvelope", "ErrorEnvelope", "FieldError", "ValidationErrorData",
		"OffsetPagination", "CursorPagination", "BatchItemResult", "BatchResult",
		"SCIMError", "SCIMListResponse", "StreamEvent",
	}
	schemas, _ := asMap(components["schemas"])
	for _, name := range requiredSchemas {
		if _, ok := schemas[name]; !ok {
			problems = append(problems, fmt.Sprintf("components.schemas missing %q", name))
		}
	}
	responses, _ := asMap(components["responses"])
	for _, status := range contract.CommonErrorStatuses {
		name := contract.ErrorResponseName(status)
		if _, ok := responses[name]; !ok {
			problems = append(problems, fmt.Sprintf("components.responses missing %q", name))
		}
	}
	headers, _ := asMap(components["headers"])
	for _, name := range []string{"X-Request-Id", "Retry-After", "ETag", "Location", "Idempotent-Replayed"} {
		if _, ok := headers[name]; !ok {
			problems = append(problems, fmt.Sprintf("components.headers missing %q", name))
		}
	}
	sec, _ := asMap(components["securitySchemes"])
	for _, name := range []string{"cookieSession", "bearerApiKey", "bearerMachine", "bearerScim"} {
		if _, ok := sec[name]; !ok {
			problems = append(problems, fmt.Sprintf("components.securitySchemes missing %q", name))
		}
	}
	return problems
}

func checkParameters(method, path string, op map[string]any, templateParams map[string]bool) []string {
	var problems []string
	raw, exists := op["parameters"]
	if !exists && len(templateParams) == 0 {
		return nil
	}
	list, ok := raw.([]any)
	if !ok {
		return []string{fmt.Sprintf("%s %s parameters must be an array", method, path)}
	}
	seen := map[string]bool{}
	declaredPath := map[string]bool{}
	for i, item := range list {
		p, ok := asMap(item)
		if !ok {
			problems = append(problems, fmt.Sprintf("%s %s parameters[%d] must be an object", method, path, i))
			continue
		}
		name, _ := p["name"].(string)
		in, _ := p["in"].(string)
		if name == "" || (in != "path" && in != "query" && in != "header") {
			problems = append(problems, fmt.Sprintf("%s %s parameters[%d] invalid name/in", method, path, i))
			continue
		}
		key := in + ":" + name
		if seen[key] {
			problems = append(problems, fmt.Sprintf("%s %s duplicate parameter %s", method, path, key))
		}
		seen[key] = true
		if in == "path" {
			declaredPath[name] = true
			if required, _ := p["required"].(bool); !required {
				problems = append(problems, fmt.Sprintf("%s %s path parameter %q must be required", method, path, name))
			}
		}
		if _, ok := asMap(p["schema"]); !ok {
			problems = append(problems, fmt.Sprintf("%s %s parameter %s missing schema", method, path, key))
		}
	}
	for name := range templateParams {
		if !declaredPath[name] {
			problems = append(problems, fmt.Sprintf("%s %s path template parameter {%s} is not declared", method, path, name))
		}
	}
	for name := range declaredPath {
		if !templateParams[name] {
			problems = append(problems, fmt.Sprintf("%s %s declares path parameter {%s} absent from path", method, path, name))
		}
	}
	return problems
}

func checkResponsesContent(method, path string, op map[string]any, doc map[string]any) []string {
	var problems []string
	responses, ok := asMap(op["responses"])
	if !ok || len(responses) == 0 {
		return []string{fmt.Sprintf("%s %s responses must be a non-empty object", method, path)}
	}
	for _, status := range sortedKeys(responses) {
		resp, ok := asMap(responses[status])
		if !ok {
			problems = append(problems, fmt.Sprintf("%s %s response %s must be an object", method, path, status))
			continue
		}
		if ref, isRef := resp["$ref"]; isRef {
			resolved, ok := resolveLocalRef(doc, fmt.Sprint(ref))
			if !ok {
				problems = append(problems, fmt.Sprintf("%s %s response %s unresolved $ref %q", method, path, status, ref))
				continue
			}
			resp, ok = asMap(resolved)
			if !ok {
				continue
			}
		}
		content, hasContent := asMap(resp["content"])
		bodyExempt := status == "101" || status == "204" || status == "304" || method == "head"
		if !hasContent || len(content) == 0 {
			if !bodyExempt {
				problems = append(problems, fmt.Sprintf("%s %s response %s missing content", method, path, status))
			}
			continue
		}
		for _, media := range sortedKeys(content) {
			spec, ok := asMap(content[media])
			if !ok {
				problems = append(problems, fmt.Sprintf("%s %s response %s media %q invalid", method, path, status, media))
				continue
			}
			if media == "text/event-stream" {
				if _, ok := asMap(spec["itemSchema"]); !ok {
					problems = append(problems, fmt.Sprintf("%s %s response %s text/event-stream missing itemSchema", method, path, status))
				}
				if _, ok := spec["schema"]; ok {
					problems = append(problems, fmt.Sprintf("%s %s response %s text/event-stream must not use schema", method, path, status))
				}
			} else if _, ok := asMap(spec["schema"]); !ok {
				problems = append(problems, fmt.Sprintf("%s %s response %s media %q missing schema", method, path, status, media))
			}
		}
	}
	return problems
}

func checkRefs(doc map[string]any) []string {
	var problems []string
	seen := map[string]bool{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch node := v.(type) {
		case map[string]any:
			if ref, ok := node["$ref"].(string); ok {
				if !strings.HasPrefix(ref, "#/components/") {
					problems = append(problems, fmt.Sprintf("%s: external or invalid $ref %q", path, ref))
				} else if !seen[ref] {
					seen[ref] = true
					if _, ok := resolveLocalRef(doc, ref); !ok {
						problems = append(problems, fmt.Sprintf("%s: unresolved $ref %q", path, ref))
					}
				}
			}
			for _, k := range sortedKeys(node) {
				walk(path+"/"+k, node[k])
			}
		case []any:
			for i, item := range node {
				walk(fmt.Sprintf("%s[%d]", path, i), item)
			}
		}
	}
	walk("$", doc)
	return problems
}

func resolveLocalRef(doc map[string]any, ref string) (any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	var cur any = doc
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := asMap(cur)
		if !ok {
			return nil, false
		}
		next, exists := m[part]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func checkLegacyKeywords(doc map[string]any) []string {
	var problems []string
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch node := v.(type) {
		case map[string]any:
			for _, keyword := range legacySchemaKeywords {
				if _, exists := node[keyword]; exists {
					problems = append(problems, fmt.Sprintf("%s: OAS 3.0 legacy keyword %q", path, keyword))
				}
			}
			for _, k := range sortedKeys(node) {
				walk(path+"/"+k, node[k])
			}
		case []any:
			for i, item := range node {
				walk(fmt.Sprintf("%s[%d]", path, i), item)
			}
		}
	}
	walk("$", doc)
	return problems
}

func checkDuplicateJSONKeys(data []byte) []string {
	var problems []string
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func(path string) error
	walk = func(path string) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key := fmt.Sprint(keyTok)
				if seen[key] {
					problems = append(problems, fmt.Sprintf("duplicate JSON key %q at %s", key, path))
				}
				seen[key] = true
				if err := walk(path + "/" + key); err != nil {
					return err
				}
			}
			_, err := dec.Token() // '}'
			return err
		case '[':
			i := 0
			for dec.More() {
				if err := walk(fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
				i++
			}
			_, err := dec.Token() // ']'
			return err
		}
		return nil
	}
	if err := walk("$"); err != nil && err != io.EOF {
		problems = append(problems, fmt.Sprintf("JSON token walk error: %v", err))
	}
	return problems
}

func checkRouteConsistency(doc map[string]any, routes []httpx.RouteMeta) []string {
	var problems []string
	want := map[string]httpx.RouteMeta{}
	for _, meta := range routes {
		if !meta.InOpenAPI() {
			continue
		}
		key := operationKey(meta.Method, httpx.NormalizePathTemplate(meta.Path))
		if prev, dup := want[key]; dup {
			problems = append(problems, fmt.Sprintf("duplicate openapi route key %q (%s and %s)", key, prev.ID, meta.ID))
			continue
		}
		want[key] = meta
	}
	got := map[string]bool{}
	paths, _ := asMap(doc["paths"])
	for path, raw := range paths {
		ops, ok := asMap(raw)
		if !ok {
			continue
		}
		for method := range ops {
			got[operationKey(strings.ToUpper(method), httpx.NormalizePathTemplate(path))] = true
		}
	}
	for key := range want {
		if !got[key] {
			problems = append(problems, fmt.Sprintf("OpenAPI missing route %q", key))
		}
	}
	for key := range got {
		if _, ok := want[key]; !ok {
			problems = append(problems, fmt.Sprintf("OpenAPI has extra/non-public route %q", key))
		}
	}
	return problems
}

func checkExtensionsAndSecurity(doc map[string]any, routes []httpx.RouteMeta) []string {
	var problems []string
	byKey := map[string]httpx.RouteMeta{}
	for _, meta := range routes {
		if meta.InOpenAPI() {
			byKey[operationKey(meta.Method, httpx.NormalizePathTemplate(meta.Path))] = meta
		}
	}
	paths, _ := asMap(doc["paths"])
	for path, rawPath := range paths {
		ops, ok := asMap(rawPath)
		if !ok {
			continue
		}
		for method, rawOp := range ops {
			op, ok := asMap(rawOp)
			if !ok {
				continue
			}
			key := operationKey(strings.ToUpper(method), httpx.NormalizePathTemplate(path))
			meta, ok := byKey[key]
			if !ok {
				continue // 由 checkRouteConsistency 报告
			}
			expectStr := map[string]string{
				"x-containix-route-id":       meta.ID,
				"x-containix-operation-id":   meta.OperationID,
				"x-containix-surface":        string(meta.Surface),
				"x-containix-module":         meta.Module,
				"x-containix-permission":     meta.Permission,
				"x-containix-scope":          string(meta.Scope),
				"x-containix-csrf":           string(meta.CSRF),
				"x-containix-elevation":      string(meta.Elevation),
				"x-containix-rate-limit":     string(meta.RateLimit),
				"x-containix-concurrency":    string(meta.Concurrency),
				"x-containix-idempotency":    string(meta.Idempotency),
				"x-containix-max-body-bytes": fmt.Sprintf("%d", contract.DefaultMaxBodyBytes()),
			}
			if d, ok := contract.Default.Descriptor(meta.Method, meta.Path); ok {
				expectStr["x-containix-pagination"] = string(d.Pagination)
				expectStr["x-containix-batch"] = string(d.Batch)
				expectStr["x-containix-max-body-bytes"] = fmt.Sprintf("%d", contract.MaxBodyBytesOf(d))
				if d.Security != nil && !contract.SecurityMatchesAuth(d.Security, meta.Auth, meta.Path) {
					problems = append(problems, fmt.Sprintf("%s: descriptor Security conflicts with route auth %q (scim=%t)",
						key, meta.Auth, contract.IsSCIMPath(meta.Path)))
				}
			}
			// security 始终按 RouteMeta.Auth + 路径前缀（含 SCIM）规则校验，不允许覆盖绕过。
			if !contract.SecurityMatchesAuth(securityArray(op["security"]), meta.Auth, meta.Path) {
				problems = append(problems, fmt.Sprintf("%s: security does not match route auth/SCIM rule", key))
			}
			for name, want := range expectStr {
				got, _ := op[name]
				gotStr := scalarString(got)
				if gotStr != want {
					problems = append(problems, fmt.Sprintf("%s: %s = %q, want %q", key, name, gotStr, want))
				}
			}
			audit, ok := op["x-containix-audit"].([]any)
			if !ok || len(audit) != len(meta.Audit) {
				problems = append(problems, fmt.Sprintf("%s: x-containix-audit does not match RouteMeta", key))
			} else {
				for i, token := range audit {
					if fmt.Sprint(token) != meta.Audit[i] {
						problems = append(problems, fmt.Sprintf("%s: x-containix-audit[%d] = %v, want %q", key, i, token, meta.Audit[i]))
					}
				}
			}
			if op["operationId"] != meta.OperationID {
				problems = append(problems, fmt.Sprintf("%s: operationId = %v, want %q", key, op["operationId"], meta.OperationID))
			}
			// SCIM 列表操作必须显式声明 x-containix-pagination: "scim" 与 startIndex/count 分页参数。
			if meta.Method == "GET" && (path == "/api/v1/scim/v2/Users" || path == "/api/v1/scim/v2/Groups") {
				if op["x-containix-pagination"] != "scim" {
					problems = append(problems, fmt.Sprintf("%s: SCIM list operation must declare x-containix-pagination: \"scim\"", key))
				}
				params, _ := op["parameters"].([]any)
				hasStart, hasCount := false, false
				for _, rawParam := range params {
					p, ok := asMap(rawParam)
					if !ok || p["in"] != "query" {
						continue
					}
					if p["name"] == "startIndex" {
						hasStart = true
					}
					if p["name"] == "count" {
						hasCount = true
					}
				}
				if !hasStart || !hasCount {
					problems = append(problems, fmt.Sprintf("%s: SCIM list operation must declare startIndex and count query parameters", key))
				}
			}
		}
	}
	return problems
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

func scalarString(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func securityArray(raw any) []map[string][]string {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string][]string, 0, len(list))
	for _, item := range list {
		alt, ok := asMap(item)
		if !ok {
			out = append(out, nil)
			continue
		}
		m := make(map[string][]string, len(alt))
		for name, scopes := range alt {
			if arr, ok := scopes.([]any); ok {
				items := make([]string, 0, len(arr))
				for _, s := range arr {
					items = append(items, fmt.Sprint(s))
				}
				m[name] = items
			} else {
				m[name] = nil
			}
		}
		out = append(out, m)
	}
	return out
}

func checkErrorResponses(doc map[string]any) []string {
	var problems []string
	paths, _ := asMap(doc["paths"])
	for path, rawPath := range paths {
		ops, ok := asMap(rawPath)
		if !ok {
			continue
		}
		scim := contract.IsSCIMPath(path)
		for method, rawOp := range ops {
			op, ok := asMap(rawOp)
			if !ok {
				continue
			}
			responses, ok := asMap(op["responses"])
			if !ok {
				continue
			}
			for status, rawResp := range responses {
				if !strings.HasPrefix(status, "4") && !strings.HasPrefix(status, "5") {
					continue
				}
				resp, ok := asMap(rawResp)
				if !ok {
					continue
				}
				ref, _ := resp["$ref"].(string)
				if scim {
					if strings.Contains(ref, "ErrorEnvelope") || schemaContainsRef(resp, "#/components/schemas/ErrorEnvelope") {
						problems = append(problems, fmt.Sprintf("%s %s response %s: SCIM must not reference ErrorEnvelope", method, path, status))
					}
					resolved := resp
					if ref != "" {
						if target, ok := resolveLocalRef(doc, ref); ok {
							if m, ok := asMap(target); ok {
								resolved = m
							}
						}
					}
					content, _ := asMap(resolved["content"])
					spec, ok := asMap(content["application/scim+json"])
					if !ok || !schemaHasRef(spec["schema"], "#/components/schemas/SCIMError") {
						problems = append(problems, fmt.Sprintf("%s %s response %s: SCIM error must use application/scim+json and SCIMError schema", method, path, status))
					}
					continue
				}
				// §7.2 条件 5：非 SCIM 错误必须引用对应状态码的通用错误响应组件，
				// 且组件本体解析后的 schema 必须包含 ErrorEnvelope（422 还须含 ValidationErrorData）。
				if ref != "" {
					wantRef := "#/components/responses/" + contract.ErrorResponseName(atoi(status))
					if ref != wantRef {
						problems = append(problems, fmt.Sprintf("%s %s response %s references %q, want %q", method, path, status, ref, wantRef))
					}
					if resolved, ok := resolveLocalRef(doc, ref); ok {
						if m, ok := asMap(resolved); ok {
							resp = m
						}
					}
				}
				if !schemaContainsRef(resp, "#/components/schemas/ErrorEnvelope") {
					problems = append(problems, fmt.Sprintf("%s %s response %s must reference common error component/ErrorEnvelope", method, path, status))
				}
				if status == "422" && !schemaContainsRef(resp, "#/components/schemas/ValidationErrorData") {
					problems = append(problems, fmt.Sprintf("%s %s response 422 must reference ValidationErrorData", method, path))
				}
			}
		}
	}
	return problems
}

func schemaHasRef(raw any, want string) bool {
	m, ok := asMap(raw)
	if !ok {
		return false
	}
	return m["$ref"] == want
}

func schemaContainsRef(v any, want string) bool {
	switch node := v.(type) {
	case map[string]any:
		if node["$ref"] == want {
			return true
		}
		for _, k := range sortedKeys(node) {
			if schemaContainsRef(node[k], want) {
				return true
			}
		}
	case []any:
		for _, item := range node {
			if schemaContainsRef(item, want) {
				return true
			}
		}
	}
	return false
}

func pathTemplateParams(path string) (map[string]bool, bool) {
	out := map[string]bool{}
	dup := false
	for _, match := range pathParamPattern.FindAllStringSubmatch(path, -1) {
		if out[match[1]] {
			dup = true
		}
		out[match[1]] = true
	}
	return out, dup
}

func operationKey(method, template string) string { return method + " " + template }

func countOpenAPIRoutes(routes []httpx.RouteMeta) int {
	n := 0
	for _, m := range routes {
		if m.InOpenAPI() {
			n++
		}
	}
	return n
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "openapicheck: "+format+"\n", args...)
	os.Exit(1)
}
