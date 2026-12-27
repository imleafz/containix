package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/httpx"
)

// Info 是 OpenAPI Info Object。
type Info struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

// Server 是 OpenAPI Server Object。
type Server struct {
	URL string `json:"url"`
}

// Components 是 OpenAPI Components Object（仅含本契约使用的固定分组）。
type Components struct {
	Schemas         map[string]Schema             `json:"schemas"`
	Responses       map[string]ResponseSpec       `json:"responses"`
	Headers         map[string]HeaderSpec         `json:"headers"`
	SecuritySchemes map[string]SecuritySchemeSpec `json:"securitySchemes"`
}

// OperationSpec 是生成的 OpenAPI Operation Object；x-containix-* 扩展逐字段来自 RouteMeta/描述符。
type OperationSpec struct {
	OperationID string                `json:"operationId"`
	Summary     string                `json:"summary,omitempty"`
	Description string                `json:"description,omitempty"`
	Tags        []string              `json:"tags,omitempty"`
	Deprecated  bool                  `json:"deprecated,omitempty"`
	Parameters  []Parameter           `json:"parameters,omitempty"`
	RequestBody *RequestBodySpec      `json:"requestBody,omitempty"`
	Responses   map[string]any        `json:"responses"`
	Security    []map[string][]string `json:"security"`

	XRouteID      string   `json:"x-containix-route-id"`
	XOperationID  string   `json:"x-containix-operation-id"`
	XSurface      string   `json:"x-containix-surface"`
	XModule       string   `json:"x-containix-module"`
	XPermission   string   `json:"x-containix-permission"`
	XScope        string   `json:"x-containix-scope"`
	XCSRF         string   `json:"x-containix-csrf"`
	XElevation    string   `json:"x-containix-elevation"`
	XAudit        []string `json:"x-containix-audit"`
	XRateLimit    string   `json:"x-containix-rate-limit"`
	XConcurrency  string   `json:"x-containix-concurrency"`
	XIdempotency  string   `json:"x-containix-idempotency"`
	XPagination   string   `json:"x-containix-pagination"`
	XBatch        string   `json:"x-containix-batch"`
	XMaxBodyBytes int64    `json:"x-containix-max-body-bytes"`
}

// Document 是 OpenAPI 3.2.1 顶层文档；字段顺序固定，确定性序列化。
type Document struct {
	OpenAPI           string                              `json:"openapi"`
	Info              Info                                `json:"info"`
	JSONSchemaDialect string                              `json:"jsonSchemaDialect"`
	Servers           []Server                            `json:"servers"`
	Paths             map[string]map[string]OperationSpec `json:"paths"`
	Components        Components                          `json:"components"`
}

// BuildDocument 从默认注册表与路由注册表生成确定性 OpenAPI 3.2.1 JSON（两空格缩进 + 末尾换行）。
func BuildDocument(routes []httpx.RouteMeta) ([]byte, error) { return Default.BuildDocument(routes) }

// DocumentOf 从默认注册表构建 OpenAPI 文档结构（供最小响应校验器复用）。
func DocumentOf(routes []httpx.RouteMeta) (*Document, error) { return Default.Document(routes) }

// BuildDocument 从指定注册表与路由元数据生成确定性 JSON 字节。
func (r *Registry) BuildDocument(routes []httpx.RouteMeta) ([]byte, error) {
	doc, err := r.Document(routes)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("contract: marshal OpenAPI document: %w", err)
	}
	return buf.Bytes(), nil
}

// Document 构建 OpenAPI 文档结构并校验双向覆盖与元数据/描述符一致性。
func (r *Registry) Document(routes []httpx.RouteMeta) (*Document, error) {
	if r == nil {
		return nil, fmt.Errorf("contract: nil registry")
	}
	if problems := r.CheckRouteCoverage(routes); len(problems) > 0 {
		return nil, fmt.Errorf("contract: route/descriptor coverage failed: %s", strings.Join(problems, "; "))
	}
	byKey := map[OperationKey]httpx.RouteMeta{}
	for _, meta := range routes {
		if meta.InOpenAPI() {
			byKey[OperationKey{Method: meta.Method, Path: meta.Path}] = meta
		}
	}

	doc := &Document{
		OpenAPI:           OpenAPIVersion,
		Info:              Info{Title: "Containix API", Version: ContractInfoVersion},
		JSONSchemaDialect: JSONSchemaDialect,
		Servers:           []Server{{URL: "/"}},
		Paths:             map[string]map[string]OperationSpec{},
		Components: Components{
			Schemas:         make(map[string]Schema, len(r.schemas)),
			Responses:       make(map[string]ResponseSpec, len(r.responses)),
			Headers:         make(map[string]HeaderSpec, len(r.headers)),
			SecuritySchemes: make(map[string]SecuritySchemeSpec, len(r.security)),
		},
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for k, v := range r.schemas {
		doc.Components.Schemas[k] = cloneSchema(v)
	}
	for k, v := range r.responses {
		doc.Components.Responses[k] = v
	}
	for k, v := range r.headers {
		doc.Components.Headers[k] = v
	}
	for k, v := range r.security {
		doc.Components.SecuritySchemes[k] = v
	}

	for _, d := range r.Descriptors() {
		key := OperationKey{Method: d.Method, Path: d.Path}
		meta, ok := byKey[key]
		if !ok {
			return nil, fmt.Errorf("contract: descriptor %s has no registered route", key)
		}
		op, err := buildOperation(d, meta)
		if err != nil {
			return nil, err
		}
		methodKey := strings.ToLower(d.Method)
		if doc.Paths[d.Path] == nil {
			doc.Paths[d.Path] = map[string]OperationSpec{}
		}
		if _, dup := doc.Paths[d.Path][methodKey]; dup {
			return nil, fmt.Errorf("contract: duplicate operation %s %s", d.Method, d.Path)
		}
		doc.Paths[d.Path][methodKey] = op
	}
	return doc, nil
}

func buildOperation(d OperationDescriptor, meta httpx.RouteMeta) (OperationSpec, error) {
	if meta.OperationID == "" {
		return OperationSpec{}, fmt.Errorf("contract: %s %s missing operation_id", d.Method, d.Path)
	}
	params := append([]Parameter(nil), d.Parameters...)
	for _, name := range pathParamNames(d.Path) {
		if !hasParameter(params, "path", name) {
			params = append(params, Parameter{
				Name: name, In: "path", Required: true,
				Schema: Schema{"type": "string", "minLength": 1},
			})
		}
	}
	sort.SliceStable(params, func(i, j int) bool {
		if params[i].In != params[j].In {
			return params[i].In < params[j].In
		}
		return params[i].Name < params[j].Name
	})
	for i := range params {
		if params[i].In == "path" {
			params[i].Required = true
		}
	}

	status := d.SuccessStatus
	if status == 0 {
		status = http.StatusOK
	}
	responses := make(map[string]any)
	successResp := d.Success
	if successResp.Description == "" {
		successResp.Description = http.StatusText(status)
	}
	if len(successResp.Content) == 0 && !bodylessResponse(d.Method, status) {
		successResp.Content = EnvelopeContent("")
	}
	responses[fmt.Sprintf("%d", status)] = successResp

	errorStatuses := d.ErrorStatuses
	if len(errorStatuses) == 0 {
		errorStatuses = CommonErrorStatuses
	}
	for _, code := range errorStatuses {
		responses[fmt.Sprintf("%d", code)] = map[string]any{
			"$ref": "#/components/responses/" + ErrorResponseName(code),
		}
	}
	for code, override := range d.StatusOverrides {
		responses[fmt.Sprintf("%d", code)] = override
	}

	if d.Security != nil && !SecurityMatchesAuth(d.Security, meta.Auth, d.Path) {
		return OperationSpec{}, fmt.Errorf("contract: %s %s descriptor Security conflicts with route auth %q (scim=%t)",
			d.Method, d.Path, meta.Auth, IsSCIMPath(d.Path))
	}
	sec := SecurityForAuth(meta.Auth, d.Path)
	if sec == nil {
		return OperationSpec{}, fmt.Errorf("contract: %s %s auth %q cannot be mapped to security", d.Method, d.Path, meta.Auth)
	}
	if meta.Idempotency == httpx.MetaIdempotencyIdempotencyKey && !hasParameter(params, "header", "Idempotency-Key") {
		return OperationSpec{}, fmt.Errorf("contract: %s %s idempotency_key requires Idempotency-Key header parameter", d.Method, d.Path)
	}
	if meta.Concurrency != httpx.MetaConcurrencyNone && !hasParameter(params, "header", "If-Match") {
		return OperationSpec{}, fmt.Errorf("contract: %s %s concurrency=%s requires If-Match header parameter", d.Method, d.Path, meta.Concurrency)
	}

	return OperationSpec{
		OperationID:   meta.OperationID,
		Summary:       d.Summary,
		Description:   d.Description,
		Tags:          d.Tags,
		Deprecated:    d.Deprecated,
		Parameters:    params,
		RequestBody:   d.RequestBody,
		Responses:     responses,
		Security:      sec,
		XRouteID:      meta.ID,
		XOperationID:  meta.OperationID,
		XSurface:      string(meta.Surface),
		XModule:       meta.Module,
		XPermission:   meta.Permission,
		XScope:        string(meta.Scope),
		XCSRF:         string(meta.CSRF),
		XElevation:    string(meta.Elevation),
		XAudit:        append([]string(nil), meta.Audit...),
		XRateLimit:    string(meta.RateLimit),
		XConcurrency:  string(meta.Concurrency),
		XIdempotency:  string(meta.Idempotency),
		XPagination:   string(d.Pagination),
		XBatch:        string(d.Batch),
		XMaxBodyBytes: MaxBodyBytesOf(d),
	}, nil
}

// bodylessResponse 报告该成功响应按 HTTP 语义无响应体（204/304/101/HEAD），
// 生成器不得为其补默认 EnvelopeContent。
func bodylessResponse(method string, status int) bool {
	if method == http.MethodHead {
		return true
	}
	switch status {
	case http.StatusNoContent, http.StatusNotModified, http.StatusSwitchingProtocols:
		return true
	default:
		return false
	}
}

func pathParamNames(path string) []string {
	var names []string
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			names = append(names, seg[1:len(seg)-1])
		}
	}
	return names
}

func hasParameter(params []Parameter, in, name string) bool {
	for _, p := range params {
		if p.In == in && p.Name == name {
			return true
		}
	}
	return false
}
