package contract

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/opsbaseline"
)

var schemaNamePattern = regexp.MustCompile(`^[A-Z][A-Za-z0-9_]*$`)

// PaginationKind 是端点分页模式（API 契约 §4.1、§7.1 x-containix-pagination）。
type PaginationKind string

const (
	PaginationNone   PaginationKind = "none"
	PaginationOffset PaginationKind = "offset"
	PaginationCursor PaginationKind = "cursor"
	PaginationSCIM   PaginationKind = "scim"
)

// BatchKind 是端点批量执行语义（API 契约 §5.4、§7.1 x-containix-batch）。
type BatchKind string

const (
	BatchNone       BatchKind = "none"
	BatchAtomic     BatchKind = "atomic"
	BatchBestEffort BatchKind = "best_effort"
)

// Parameter 是 OpenAPI 操作参数描述符与生成对象（path/query/header）。
type Parameter struct {
	Name        string `json:"name"`
	In          string `json:"in"`
	Required    bool   `json:"required,omitempty"`
	Description string `json:"description,omitempty"`
	Schema      Schema `json:"schema"`
}

// MediaTypeSpec 是 OpenAPI Media Type Object。
// SSE 端点只设置 ItemSchema（text/event-stream + itemSchema），普通响应只设置 Schema。
type MediaTypeSpec struct {
	Schema     Schema `json:"schema,omitempty"`
	ItemSchema Schema `json:"itemSchema,omitempty"`
}

// RequestBodySpec 是 OpenAPI Request Body Object。
type RequestBodySpec struct {
	Description string                   `json:"description,omitempty"`
	Required    bool                     `json:"required,omitempty"`
	Content     map[string]MediaTypeSpec `json:"content"`
}

// ResponseSpec 是 OpenAPI Response Object。
type ResponseSpec struct {
	Description string                   `json:"description"`
	Headers     map[string]any           `json:"headers,omitempty"`
	Content     map[string]MediaTypeSpec `json:"content,omitempty"`
}

// OperationDescriptor 是一条公开 OpenAPI 路由的描述符。
// 路由元数据（method/path/auth/module/...）来自 internal/httpx.RouteMeta，不在本描述符中复制。
type OperationDescriptor struct {
	Method      string
	Path        string
	Summary     string
	Description string
	Tags        []string
	Deprecated  bool
	Parameters  []Parameter
	RequestBody *RequestBodySpec
	// Success 定义成功响应；SuccessStatus 默认为 200，Content 默认为 EnvelopeContent("")。
	Success       ResponseSpec
	SuccessStatus int
	// StatusOverrides 覆盖/追加特定状态码（如 101、201、202、204、SCIM 错误体）。
	StatusOverrides map[int]ResponseSpec
	// ErrorStatuses 为空时使用全部通用错误组件（400..507）。
	ErrorStatuses []int
	// Security 覆盖默认由 RouteMeta.Auth 推导的安全方案（SCIM 使用 bearerScim）。
	Security []map[string][]string
	// Pagination/Batch/MaxBodyBytes 必须与契约描述符及检查器扩展一致。
	Pagination   PaginationKind
	Batch        BatchKind
	MaxBodyBytes int64 // 0 表示使用 opsbaseline.DefaultMaxBodyBytes
}

// OperationKey 唯一标识一条（方法，路径模板）操作。
type OperationKey struct {
	Method string
	Path   string
}

func (k OperationKey) String() string { return k.Method + " " + k.Path }

// Registry 是契约描述符与命名 DTO Schema 的线程安全注册表。
// Default 为生产/工具共享的全局注册表；测试可使用 NewRegistry 隔离。
type Registry struct {
	mu         sync.RWMutex
	operations map[OperationKey]OperationDescriptor
	schemas    map[string]Schema
	responses  map[string]ResponseSpec
	headers    map[string]HeaderSpec
	security   map[string]SecuritySchemeSpec
}

// Default 是进程内共享的契约描述符注册表。
var Default = NewRegistry()

// NewRegistry 构造空的契约注册表并预置公共组件。
func NewRegistry() *Registry {
	r := &Registry{
		operations: map[OperationKey]OperationDescriptor{},
		schemas:    map[string]Schema{},
		responses:  map[string]ResponseSpec{},
		headers:    map[string]HeaderSpec{},
		security:   map[string]SecuritySchemeSpec{},
	}
	r.installCommon()
	return r
}

// Register 校验并注册一条操作描述符；重复或非法描述符返回错误（fail-closed）。
func (r *Registry) Register(d OperationDescriptor) error {
	if r == nil {
		return fmt.Errorf("contract: nil registry")
	}
	if err := validateDescriptor(d); err != nil {
		return err
	}
	key := OperationKey{Method: d.Method, Path: d.Path}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.operations[key]; exists {
		return fmt.Errorf("contract: duplicate operation descriptor %s", key)
	}
	r.operations[key] = d
	return nil
}

// MustRegister 注册描述符；编程错误时 panic（fail-closed）。
func (r *Registry) MustRegister(d OperationDescriptor) {
	if err := r.Register(d); err != nil {
		panic(err)
	}
}

// MustRegister 向全局默认注册表注册描述符；编程错误时 panic。
func MustRegister(d OperationDescriptor) { Default.MustRegister(d) }

// Descriptor 返回指定方法与路径模板的操作描述符。
func (r *Registry) Descriptor(method, path string) (OperationDescriptor, bool) {
	if r == nil {
		return OperationDescriptor{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.operations[OperationKey{Method: method, Path: path}]
	return d, ok
}

// Descriptors 返回按 method+path 排序的全部描述符快照。
func (r *Registry) Descriptors() []OperationDescriptor {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	keys := make([]OperationKey, 0, len(r.operations))
	for k := range r.operations {
		keys = append(keys, k)
	}
	sortOperationKeys(keys)
	out := make([]OperationDescriptor, 0, len(keys))
	for _, k := range keys {
		out = append(out, r.operations[k])
	}
	return out
}

// CheckRouteCoverage 校验路由注册表与描述符双向一一对应（§7.2 条件 3）。
// 缺少描述符的公开路由或多余的孤立描述符均返回可定位错误。
func (r *Registry) CheckRouteCoverage(routes []httpx.RouteMeta) []string {
	var problems []string
	registered := map[OperationKey]httpx.RouteMeta{}
	for _, meta := range routes {
		if !meta.InOpenAPI() {
			continue
		}
		key := OperationKey{Method: meta.Method, Path: meta.Path}
		if prev, dup := registered[key]; dup {
			problems = append(problems, fmt.Sprintf("duplicate openapi route %s (%s and %s)", key, prev.ID, meta.ID))
			continue
		}
		registered[key] = meta
		d, ok := r.Descriptor(meta.Method, meta.Path)
		if !ok {
			problems = append(problems, fmt.Sprintf("missing contract descriptor for route %s (%s)", meta.ID, key))
		} else if d.Security != nil && !SecurityMatchesAuth(d.Security, meta.Auth, meta.Path) {
			problems = append(problems, fmt.Sprintf("descriptor Security for %s conflicts with route auth %q (scim=%t)",
				key, meta.Auth, IsSCIMPath(meta.Path)))
		}
	}
	for _, d := range r.Descriptors() {
		key := OperationKey{Method: d.Method, Path: d.Path}
		if _, ok := registered[key]; !ok {
			problems = append(problems, fmt.Sprintf("orphan contract descriptor %s has no registered route", key))
		}
	}
	return problems
}

// SecurityMatchesAuth 报告 security 数组是否与 RouteMeta.Auth 及路径前缀（含 SCIM）的规则一致。
func SecurityMatchesAuth(security []map[string][]string, auth httpx.MetaAuth, path string) bool {
	want := SecurityForAuth(auth, path)
	if want == nil {
		return security == nil
	}
	if len(security) != len(want) {
		return false
	}
	for i, alt := range security {
		if len(alt) != len(want[i]) {
			return false
		}
		for name, wantScopes := range want[i] {
			gotScopes, ok := alt[name]
			if !ok || len(gotScopes) != len(wantScopes) {
				return false
			}
			for j := range wantScopes {
				if gotScopes[j] != wantScopes[j] {
					return false
				}
			}
		}
	}
	return true
}

// MaxBodyBytesOf 返回描述符声明的请求体上限（0 时取默认 1 MiB）。
func MaxBodyBytesOf(d OperationDescriptor) int64 {
	if d.MaxBodyBytes > 0 {
		return d.MaxBodyBytes
	}
	return opsbaseline.DefaultMaxBodyBytes
}

func validateDescriptor(d OperationDescriptor) error {
	if d.Method == "" || d.Path == "" {
		return fmt.Errorf("contract: descriptor method and path are required")
	}
	if !strings.HasPrefix(d.Path, "/api/v1/") {
		return fmt.Errorf("contract: descriptor path %q must be under /api/v1/", d.Path)
	}
	if strings.HasSuffix(d.Path, "/") {
		return fmt.Errorf("contract: descriptor path %q must not end with /", d.Path)
	}
	switch d.Pagination {
	case PaginationNone, PaginationOffset, PaginationCursor, PaginationSCIM:
	default:
		return fmt.Errorf("contract: %s invalid pagination %q", d.Path, d.Pagination)
	}
	switch d.Batch {
	case BatchNone, BatchAtomic, BatchBestEffort:
	default:
		return fmt.Errorf("contract: %s invalid batch %q", d.Path, d.Batch)
	}
	if d.MaxBodyBytes < 0 {
		return fmt.Errorf("contract: %s negative max-body-bytes %d", d.Path, d.MaxBodyBytes)
	}
	seen := map[string]bool{}
	for _, p := range d.Parameters {
		switch p.In {
		case "path", "query", "header":
		default:
			return fmt.Errorf("contract: %s invalid parameter %q location %q", d.Path, p.Name, p.In)
		}
		if p.Name == "" || len(p.Schema) == 0 {
			return fmt.Errorf("contract: %s parameter missing name or schema", d.Path)
		}
		k := p.In + ":" + p.Name
		if seen[k] {
			return fmt.Errorf("contract: %s duplicate parameter %s", d.Path, k)
		}
		seen[k] = true
	}
	if d.Pagination == PaginationSCIM {
		if !IsSCIMPath(d.Path) {
			return fmt.Errorf("contract: %s scim pagination only allowed under %s", d.Path, SCIMPathPrefix)
		}
		if !seen["query:startIndex"] || !seen["query:count"] {
			return fmt.Errorf("contract: %s scim list pagination requires startIndex and count query parameters", d.Path)
		}
	}
	if d.Pagination == PaginationOffset && (!seen["query:limit"] || !seen["query:offset"]) {
		return fmt.Errorf("contract: %s offset pagination requires limit and offset query parameters", d.Path)
	}
	if d.Pagination == PaginationCursor && (!seen["query:limit"] || !seen["query:cursor"]) {
		return fmt.Errorf("contract: %s cursor pagination requires limit and cursor query parameters", d.Path)
	}
	if d.Batch != BatchNone && d.RequestBody == nil {
		return fmt.Errorf("contract: %s batch operation requires a request body", d.Path)
	}
	return nil
}

func sortOperationKeys(keys []OperationKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Path != keys[j].Path {
			return keys[i].Path < keys[j].Path
		}
		return methodOrder(keys[i].Method) < methodOrder(keys[j].Method)
	})
}

func methodOrder(method string) int {
	switch method {
	case "GET":
		return 0
	case "HEAD":
		return 1
	case "POST":
		return 2
	case "PUT":
		return 3
	case "PATCH":
		return 4
	case "DELETE":
		return 5
	default:
		return 99
	}
}
