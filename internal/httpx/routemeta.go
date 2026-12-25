package httpx

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/imleafz/containix/internal/opsbaseline"
)

// MetaSurface 是路由访问面枚举（API 契约 §8.1）。
type MetaSurface string

const (
	MetaSurfacePage     MetaSurface = "page"
	MetaSurfaceFragment MetaSurface = "fragment"
	MetaSurfaceAPI      MetaSurface = "api"
	MetaSurfaceSSE      MetaSurface = "sse"
	MetaSurfaceWS       MetaSurface = "ws"
	MetaSurfaceMachine  MetaSurface = "machine"
	MetaSurfaceInternal MetaSurface = "internal"
	MetaSurfaceProbe    MetaSurface = "probe"
)

// MetaAuth 是路由认证方式枚举。
type MetaAuth string

const (
	MetaAuthPublic          MetaAuth = "public"
	MetaAuthSession         MetaAuth = "session"
	MetaAuthAPIKey          MetaAuth = "api_key"
	MetaAuthSessionOrAPIKey MetaAuth = "session_or_api_key"
	MetaAuthMachineToken    MetaAuth = "machine_token"
	MetaAuthInternalToken   MetaAuth = "internal_token"
	MetaAuthOpsToken        MetaAuth = "ops_token"
	MetaAuthNone            MetaAuth = "none"
)

// MetaScope 是路由作用域枚举。
type MetaScope string

const (
	MetaScopePlatform    MetaScope = "platform"
	MetaScopeTeam        MetaScope = "team"
	MetaScopeEnvironment MetaScope = "environment"
	MetaScopeObject      MetaScope = "object"
	MetaScopeSelf        MetaScope = "self"
	MetaScopeNone        MetaScope = "none"
)

// MetaCSRF 是 CSRF 校验策略枚举。
type MetaCSRF string

const (
	MetaCSRFRequired MetaCSRF = "required"
	MetaCSRFNone     MetaCSRF = "none"
)

// MetaElevation 是 break-glass 要求枚举。
type MetaElevation string

const (
	MetaElevationRequired MetaElevation = "required"
	MetaElevationNone     MetaElevation = "none"
)

// MetaRateLimit 是限流档位枚举。
type MetaRateLimit string

const (
	MetaRateLimitAPIDefault MetaRateLimit = "api_default"
	MetaRateLimitAuth       MetaRateLimit = "auth"
	MetaRateLimitTool       MetaRateLimit = "tool"
	MetaRateLimitExempt     MetaRateLimit = "exempt"
)

// MetaConcurrency 是乐观并发要求枚举。
type MetaConcurrency string

const (
	MetaConcurrencyNone            MetaConcurrency = "none"
	MetaConcurrencyETagOptional    MetaConcurrency = "etag_optional"
	MetaConcurrencyETagRequired    MetaConcurrency = "etag_required"
	MetaConcurrencyVersionRequired MetaConcurrency = "version_required"
)

// MetaIdempotency 是幂等键策略枚举。
type MetaIdempotency string

const (
	MetaIdempotencyNone           MetaIdempotency = "none"
	MetaIdempotencyIdempotencyKey MetaIdempotency = "idempotency_key"
)

// 审计元数据 token 固定取值（事件名由 #66 映射）。
const (
	AuditTokenNone    = "none"
	AuditTokenSuccess = "success"
	AuditTokenDenial  = "denial"
	AuditTokenAuth    = "auth"
)

// 路由元数据校验错误哨兵。
var (
	// ErrInvalidRouteMeta 表示 RouteMeta 未通过 Validate（非法枚举/路径/组合约束）。
	ErrInvalidRouteMeta = errors.New("httpx: invalid route metadata")
	// ErrDuplicateRouteMeta 表示注册时 id、operation_id 或 (method, path) 重复。
	ErrDuplicateRouteMeta = errors.New("httpx: duplicate route metadata")
)

var (
	routeIDPattern      = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	operationIDPattern  = regexp.MustCompile(`^[a-z][a-zA-Z0-9]*$`)
	pathParamPattern    = regexp.MustCompile(`^\{([a-zA-Z][a-zA-Z0-9_]*)\}$`)
	permissionPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$`)
	allowedRouteMethods = map[string]bool{
		"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	}
	allowedModules = map[string]bool{
		"modules.docker_standalone": true,
		"modules.docker_swarm":      true,
		"modules.kubernetes":        true,
		"modules.helm":              true,
		"modules.node_files":        true,
		"modules.node_files_write":  true,
		"modules.image_scan":        true,
		"modules.notifications":     true,
	}
	allowedPermissions = buildPermissionCatalog()
)

func buildPermissionCatalog() map[string]bool {
	catalog := map[string]bool{}
	add := func(resource string, actions ...string) {
		for _, action := range actions {
			catalog[resource+":"+action] = true
		}
	}
	// 安全基线 §5.4 静态权限目录（#57 后续会以正式目录包固化/替换校验来源）。
	add("user", "list", "read", "create", "update", "delete")
	add("team", "list", "create", "delete", "read", "update")
	add("membership", "manage")
	add("role", "list")
	add("settings", "read", "update")
	add("audit", "read", "manage")
	add("identity", "list", "read", "manage", "use")
	add("notification", "read", "manage")
	add("environment", "list", "read", "update", "create", "delete", "manage", "claim")
	add("node", "list", "read", "update", "manage")
	add("node_file", "list", "read", "update")
	add("container", "list", "read", "use", "create", "update", "delete", "logs", "exec", "share")
	add("image", "list", "read", "create", "update", "delete", "scan", "cancel", "share")
	add("volume", "list", "read", "create", "delete", "use", "share")
	add("network", "list", "read", "create", "delete", "use", "share")
	add("project", "list", "read", "create", "update", "delete", "use", "logs")
	add("service", "list", "read", "create", "update", "delete", "logs")
	add("config", "list", "read", "create", "update", "delete", "share")
	add("secret", "list", "create", "update", "delete", "share")
	add("registry", "list", "read", "create", "update", "delete")
	return catalog
}

// IsKnownPermission 报告表达式是否属于安全基线 §5.4 权限目录。
func IsKnownPermission(expression string) bool {
	return allowedPermissions[expression]
}

// RouteMeta 是注册路由的完整访问面元数据（API 契约 §8.1）。
// 所有字段必须显式声明；零值/非法/重复条目由 Validate/Register 拒绝（fail-closed）。
type RouteMeta struct {
	ID          string          `json:"id"`
	OperationID string          `json:"operation_id"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Surface     MetaSurface     `json:"surface"`
	Auth        MetaAuth        `json:"auth"`
	Module      string          `json:"module"`
	Permission  string          `json:"permission"`
	Scope       MetaScope       `json:"scope"`
	CSRF        MetaCSRF        `json:"csrf"`
	Elevation   MetaElevation   `json:"elevation"`
	Audit       []string        `json:"audit"`
	RateLimit   MetaRateLimit   `json:"rate_limit"`
	Concurrency MetaConcurrency `json:"concurrency"`
	Idempotency MetaIdempotency `json:"idempotency"`
}

// InOpenAPI 返回该路由是否必须出现在公开 OpenAPI 契约中（派生字段）。
func (m RouteMeta) InOpenAPI() bool {
	switch m.Surface {
	case MetaSurfaceAPI, MetaSurfaceSSE, MetaSurfaceWS, MetaSurfaceMachine:
		return true
	default:
		return false
	}
}

// HasAuditToken 报告路由审计元数据是否包含指定 token。
func (m RouteMeta) HasAuditToken(token string) bool {
	for _, t := range m.Audit {
		if t == token {
			return true
		}
	}
	return false
}

// ResponseSurface 将访问面映射为 #42 统一错误/响应格式面。
func (m RouteMeta) ResponseSurface() Surface {
	switch m.Surface {
	case MetaSurfaceAPI, MetaSurfaceSSE, MetaSurfaceWS, MetaSurfaceMachine, MetaSurfaceInternal:
		return SurfaceAPI
	case MetaSurfacePage, MetaSurfaceFragment:
		return SurfaceHTML
	case MetaSurfaceProbe:
		return SurfaceProbe
	default:
		return SurfaceHTML
	}
}

// Clone 返回 RouteMeta 的深拷贝（Audit 切片不共享底层数组）。
func (m RouteMeta) Clone() RouteMeta {
	m.Audit = append([]string(nil), m.Audit...)
	return m
}

// IsUnsafeMethod 报告方法是否为会改变状态的 HTTP 方法。
func IsUnsafeMethod(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func metaErr(m RouteMeta, format string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalidRouteMeta, m.ID, fmt.Sprintf(format, args...))
}

// Validate 校验 RouteMeta 的字段枚举、路径语法、访问面与组合约束（API 契约 §8.1）。
// 任何零值、未声明或非法组合都返回 ErrInvalidRouteMeta；注册表只接受通过校验的条目。
func (m RouteMeta) Validate() error {
	if !routeIDPattern.MatchString(m.ID) {
		return metaErr(m, "id must match %s", routeIDPattern.String())
	}
	switch m.Surface {
	case MetaSurfacePage, MetaSurfaceFragment, MetaSurfaceAPI, MetaSurfaceSSE, MetaSurfaceWS,
		MetaSurfaceMachine, MetaSurfaceInternal, MetaSurfaceProbe:
	default:
		return metaErr(m, "unknown surface %q", m.Surface)
	}
	opRequired := m.Surface == MetaSurfaceAPI || m.Surface == MetaSurfaceSSE ||
		m.Surface == MetaSurfaceWS || m.Surface == MetaSurfaceMachine || m.Surface == MetaSurfaceProbe
	if m.OperationID == "" {
		if opRequired {
			return metaErr(m, "operation_id is required for surface %q", m.Surface)
		}
	} else if !operationIDPattern.MatchString(m.OperationID) {
		return metaErr(m, "operation_id must match %s", operationIDPattern.String())
	}
	if !allowedRouteMethods[m.Method] {
		return metaErr(m, "unknown method %q", m.Method)
	}
	if err := validateRoutePath(m); err != nil {
		return err
	}
	switch m.Auth {
	case MetaAuthPublic, MetaAuthSession, MetaAuthAPIKey, MetaAuthSessionOrAPIKey,
		MetaAuthMachineToken, MetaAuthInternalToken, MetaAuthOpsToken, MetaAuthNone:
	default:
		return metaErr(m, "unknown auth %q", m.Auth)
	}
	switch m.Scope {
	case MetaScopePlatform, MetaScopeTeam, MetaScopeEnvironment, MetaScopeObject, MetaScopeSelf, MetaScopeNone:
	default:
		return metaErr(m, "unknown scope %q", m.Scope)
	}
	switch m.CSRF {
	case MetaCSRFRequired, MetaCSRFNone:
	default:
		return metaErr(m, "unknown csrf %q", m.CSRF)
	}
	switch m.Elevation {
	case MetaElevationRequired, MetaElevationNone:
	default:
		return metaErr(m, "unknown elevation %q", m.Elevation)
	}
	switch m.RateLimit {
	case MetaRateLimitAPIDefault, MetaRateLimitAuth, MetaRateLimitTool, MetaRateLimitExempt:
	default:
		return metaErr(m, "unknown rate_limit %q", m.RateLimit)
	}
	switch m.Concurrency {
	case MetaConcurrencyNone, MetaConcurrencyETagOptional, MetaConcurrencyETagRequired, MetaConcurrencyVersionRequired:
	default:
		return metaErr(m, "unknown concurrency %q", m.Concurrency)
	}
	switch m.Idempotency {
	case MetaIdempotencyNone, MetaIdempotencyIdempotencyKey:
	default:
		return metaErr(m, "unknown idempotency %q", m.Idempotency)
	}
	if m.Module != "" && !allowedModules[m.Module] {
		return metaErr(m, "unknown module %q", m.Module)
	}
	if err := validateAuditTokens(m); err != nil {
		return err
	}
	if err := validateSurfaceAuthPath(m); err != nil {
		return err
	}
	if m.Permission != "" {
		if !permissionPattern.MatchString(m.Permission) || !allowedPermissions[m.Permission] {
			return metaErr(m, "unknown permission %q", m.Permission)
		}
		switch m.Auth {
		case MetaAuthSession, MetaAuthAPIKey, MetaAuthSessionOrAPIKey, MetaAuthMachineToken:
		default:
			return metaErr(m, "permission requires an authenticated route, got auth %q", m.Auth)
		}
	}
	if err := validateCSRF(m); err != nil {
		return err
	}
	if m.Elevation == MetaElevationRequired {
		if m.Auth != MetaAuthSession && m.Auth != MetaAuthSessionOrAPIKey {
			return metaErr(m, "elevation=required requires session or session_or_api_key auth")
		}
	}
	if err := validateRateLimit(m); err != nil {
		return err
	}
	if err := validateConcurrencyAndIdempotency(m); err != nil {
		return err
	}
	if m.Surface == MetaSurfaceProbe {
		if err := validateProbeMeta(m); err != nil {
			return err
		}
	}
	return nil
}

func validateRoutePath(m RouteMeta) error {
	path := m.Path
	if path == "" || !strings.HasPrefix(path, "/") {
		return metaErr(m, "path must start with /")
	}
	if strings.ContainsAny(path, "?#\\ \t\r\n%") {
		return metaErr(m, "path contains forbidden character")
	}
	for _, rn := range path {
		if unicode.IsControl(rn) {
			return metaErr(m, "path contains control character")
		}
	}
	if strings.Contains(path, "*") {
		return metaErr(m, "catch-all path templates are not allowed")
	}
	if path == "/" {
		if m.Surface != MetaSurfacePage && m.Surface != MetaSurfaceFragment {
			return metaErr(m, "root path / is only allowed for page/fragment routes")
		}
		if m.Method != "GET" && m.Method != "HEAD" {
			return metaErr(m, "root path / requires GET or HEAD")
		}
		return nil
	}
	prefixException := path == opsbaseline.PathPprofPrefix &&
		m.Surface == MetaSurfaceProbe && m.Auth == MetaAuthOpsToken
	if strings.HasSuffix(path, "/") && !prefixException {
		return metaErr(m, "path must not end with / (except fixed %s probe prefix)", opsbaseline.PathPprofPrefix)
	}
	if prefixException {
		return nil
	}
	if strings.Contains(path, "//") {
		return metaErr(m, "path must not contain empty segments")
	}
	seen := map[string]bool{}
	segments := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, seg := range segments {
		if seg == "" {
			return metaErr(m, "path must not contain empty segments")
		}
		if seg == "." || seg == ".." {
			return metaErr(m, "path must not contain dot segments")
		}
		if strings.HasPrefix(seg, "{") || strings.HasSuffix(seg, "}") {
			match := pathParamPattern.FindStringSubmatch(seg)
			if match == nil {
				return metaErr(m, "path parameter %q must be a single-segment {name}", seg)
			}
			if seen[match[1]] {
				return metaErr(m, "duplicate path parameter %q", match[1])
			}
			seen[match[1]] = true
			continue
		}
		if strings.ContainsAny(seg, "{}") {
			return metaErr(m, "malformed path parameter segment %q", seg)
		}
	}
	return nil
}

func validateAuditTokens(m RouteMeta) error {
	if len(m.Audit) == 0 {
		return metaErr(m, "audit must not be empty")
	}
	seen := map[string]bool{}
	hasNone := false
	for _, token := range m.Audit {
		switch token {
		case AuditTokenNone:
			hasNone = true
		case AuditTokenSuccess, AuditTokenDenial, AuditTokenAuth:
		default:
			return metaErr(m, "unknown audit token %q", token)
		}
		if seen[token] {
			return metaErr(m, "duplicate audit token %q", token)
		}
		seen[token] = true
	}
	if hasNone && len(m.Audit) != 1 {
		return metaErr(m, "audit token none cannot combine with other tokens")
	}
	return nil
}

func validateSurfaceAuthPath(m RouteMeta) error {
	path := m.Path
	switch m.Surface {
	case MetaSurfaceAPI, MetaSurfaceSSE, MetaSurfaceWS, MetaSurfaceMachine:
		if !strings.HasPrefix(path, "/api/v1/") {
			return metaErr(m, "surface %s path must be under /api/v1/", m.Surface)
		}
	case MetaSurfaceInternal:
		if !strings.HasPrefix(path, "/internal/") {
			return metaErr(m, "internal surface path must be under /internal/")
		}
	case MetaSurfacePage, MetaSurfaceFragment:
		if strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/internal/") ||
			strings.HasPrefix(path, "/static/") || path == "/static" ||
			strings.HasPrefix(path, "/debug/pprof") || path == "/metrics" ||
			path == "/health" || path == "/ready" {
			return metaErr(m, "page/fragment path conflicts with reserved prefix %q", path)
		}
	case MetaSurfaceProbe:
		// 固定探针元数据由 validateProbeMeta 校验。
	}

	switch m.Surface {
	case MetaSurfaceAPI:
		switch m.Auth {
		case MetaAuthPublic, MetaAuthSession, MetaAuthAPIKey, MetaAuthSessionOrAPIKey:
		default:
			return metaErr(m, "api surface does not allow auth %q", m.Auth)
		}
	case MetaSurfaceSSE:
		if m.Auth != MetaAuthSession {
			return metaErr(m, "sse surface requires session auth")
		}
	case MetaSurfaceWS:
		if m.Auth != MetaAuthSession && m.Auth != MetaAuthMachineToken {
			return metaErr(m, "ws surface requires session or machine_token auth")
		}
	case MetaSurfaceMachine:
		if m.Auth != MetaAuthMachineToken {
			return metaErr(m, "machine surface requires machine_token auth")
		}
	case MetaSurfaceInternal:
		if m.Auth != MetaAuthInternalToken {
			return metaErr(m, "internal surface requires internal_token auth")
		}
	case MetaSurfacePage, MetaSurfaceFragment:
		switch m.Auth {
		case MetaAuthPublic, MetaAuthSession, MetaAuthNone:
		default:
			return metaErr(m, "page/fragment surface does not allow auth %q", m.Auth)
		}
	case MetaSurfaceProbe:
		if m.Auth != MetaAuthPublic && m.Auth != MetaAuthOpsToken {
			return metaErr(m, "probe surface requires public or ops_token auth")
		}
	}

	if m.Auth == MetaAuthOpsToken && m.Surface != MetaSurfaceProbe {
		return metaErr(m, "ops_token is only allowed on fixed probe routes")
	}
	if m.Auth == MetaAuthInternalToken && m.Surface != MetaSurfaceInternal {
		return metaErr(m, "internal_token is only allowed on internal routes")
	}
	if m.Auth == MetaAuthMachineToken && m.Surface != MetaSurfaceMachine && m.Surface != MetaSurfaceWS {
		return metaErr(m, "machine_token is only allowed on machine/ws routes")
	}
	if m.Auth == MetaAuthAPIKey && m.Surface != MetaSurfaceAPI {
		return metaErr(m, "api_key auth is only allowed on api routes")
	}
	if m.Auth == MetaAuthSessionOrAPIKey && m.Surface != MetaSurfaceAPI {
		return metaErr(m, "session_or_api_key auth is only allowed on api routes")
	}
	if m.Auth == MetaAuthNone && m.Surface != MetaSurfacePage && m.Surface != MetaSurfaceFragment {
		return metaErr(m, "auth=none is only allowed on page/fragment routes")
	}
	if (m.Surface == MetaSurfaceSSE || m.Surface == MetaSurfaceWS) && m.Method != "GET" {
		return metaErr(m, "surface %s only supports GET (protocol handshake/stream)", m.Surface)
	}
	return nil
}

func validateCSRF(m RouteMeta) error {
	if m.Method == "GET" || m.Method == "HEAD" {
		if m.CSRF != MetaCSRFNone {
			return metaErr(m, "GET/HEAD routes must declare csrf=none")
		}
		return nil
	}
	switch m.Auth {
	case MetaAuthAPIKey, MetaAuthMachineToken, MetaAuthInternalToken:
		if m.CSRF != MetaCSRFNone {
			return metaErr(m, "token-only write routes must declare csrf=none")
		}
	default:
		if m.CSRF != MetaCSRFRequired {
			return metaErr(m, "unsafe cookie/public routes must declare csrf=required")
		}
	}
	return nil
}

func validateRateLimit(m RouteMeta) error {
	switch m.Surface {
	case MetaSurfaceProbe, MetaSurfaceInternal, MetaSurfaceSSE, MetaSurfaceWS:
		if m.RateLimit != MetaRateLimitExempt {
			return metaErr(m, "surface %s requires rate_limit=exempt", m.Surface)
		}
		return nil
	}
	if m.Surface == MetaSurfacePage || m.Surface == MetaSurfaceFragment {
		safe := m.Method == "GET" || m.Method == "HEAD"
		if safe && m.RateLimit != MetaRateLimitExempt {
			return metaErr(m, "read-only page/fragment routes must declare rate_limit=exempt")
		}
		if !safe && m.RateLimit == MetaRateLimitExempt {
			return metaErr(m, "write page/fragment routes must not declare rate_limit=exempt")
		}
	}
	if m.RateLimit == MetaRateLimitExempt && (m.Surface == MetaSurfaceAPI || m.Surface == MetaSurfaceMachine) {
		return metaErr(m, "rate_limit=exempt is not allowed on api/machine routes")
	}
	if m.RateLimit == MetaRateLimitTool {
		if m.Surface != MetaSurfaceAPI || m.Method != "POST" {
			return metaErr(m, "rate_limit=tool is only allowed on POST api routes")
		}
	}
	return nil
}

func validateConcurrencyAndIdempotency(m RouteMeta) error {
	writeMethod := m.Method == "PUT" || m.Method == "PATCH" || m.Method == "DELETE"
	if !writeMethod && m.Concurrency != MetaConcurrencyNone {
		return metaErr(m, "concurrency=%s requires PUT/PATCH/DELETE", m.Concurrency)
	}
	if m.Concurrency == MetaConcurrencyVersionRequired && m.Path != "/api/v1/settings" {
		return metaErr(m, "concurrency=version_required is only allowed for /api/v1/settings (system_settings.version)")
	}
	if m.Idempotency == MetaIdempotencyIdempotencyKey {
		if m.Method != "POST" {
			return metaErr(m, "idempotency_key requires POST")
		}
		if m.Surface != MetaSurfaceAPI {
			return metaErr(m, "idempotency_key is only allowed on api routes")
		}
	}
	return nil
}

func validateProbeMeta(m RouteMeta) error {
	var fixed *opsbaseline.Endpoint
	for i := range opsbaseline.OpsEndpoints {
		if opsbaseline.OpsEndpoints[i].Path == m.Path {
			fixed = &opsbaseline.OpsEndpoints[i]
			break
		}
	}
	if fixed == nil {
		return metaErr(m, "probe path %q is not a fixed operations endpoint", m.Path)
	}
	if m.Method != fixed.Method || m.ID != fixed.ID || m.OperationID != fixed.OperationID ||
		string(m.Surface) != fixed.Surface || string(m.Auth) != fixed.Auth {
		return metaErr(m, "probe metadata does not match fixed operations baseline for %s", m.Path)
	}
	if m.Module != "" || m.Permission != "" || m.Scope != MetaScopeNone || m.CSRF != MetaCSRFNone ||
		m.Elevation != MetaElevationNone || m.RateLimit != MetaRateLimitExempt ||
		m.Concurrency != MetaConcurrencyNone || m.Idempotency != MetaIdempotencyNone ||
		len(m.Audit) != 1 || m.Audit[0] != AuditTokenNone {
		return metaErr(m, "probe %s has fixed module/permission/scope/csrf/elevation/audit/rate_limit/concurrency/idempotency", m.Path)
	}
	if fixed.PathPrefix {
		if m.Path != opsbaseline.PathPprofPrefix {
			return metaErr(m, "pprof prefix metadata must use %s", opsbaseline.PathPprofPrefix)
		}
	} else if strings.HasSuffix(m.Path, "/") {
		return metaErr(m, "probe path %s must not end with /", m.Path)
	}
	return nil
}
