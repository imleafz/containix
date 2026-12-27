package httpx

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
)

// AuthMethod 是实际生效的认证方式（由路由元数据 auth 与凭据载体确定）。
type AuthMethod string

const (
	AuthMethodSession       AuthMethod = "session"
	AuthMethodAPIKey        AuthMethod = "api_key"
	AuthMethodMachineToken  AuthMethod = "machine_token"
	AuthMethodInternalToken AuthMethod = "internal_token"
	AuthMethodOpsToken      AuthMethod = "ops_token"
)

// Principal 是认证成功后的请求主体。仅包含内部 ID 与安全分类，不含令牌/秘密。
type Principal struct {
	Method      AuthMethod
	ActorType   string // user / api_key / agent / internal / ops
	ActorID     string // 内部 ID（用户 ID、API Key ID 等）
	PrincipalID string // 阶段二主体限流键（会话 ID 或 API Key ID 等）
}

// Authenticated 报告请求是否已通过认证。
func (p Principal) Authenticated() bool { return p.Method != "" }

// ErrUnauthenticated 供 Authenticator 表示凭据缺失/无效/过期/混合等认证失败；
// 网关将其统一映射为 401 UNAUTHENTICATED，不向客户端泄露原因。
var ErrUnauthenticated = errors.New("httpx: unauthenticated")

// errMixedCredentials 表示同一请求同时携带会话 Cookie 与其他凭据载体；网关一律
// 返回 401（包括整页 HTML GET，禁止 303 登录跳转），不调用 Authenticator。
var errMixedCredentials = errors.New("httpx: mixed credentials")

// Authenticator 解析路由声明的凭据种类（#49/#57/#63 等后续实现）。
// mode 为实际要求解析的凭据模式；返回的 Principal.Method 必须与 mode 一致。
// 任何错误都按未认证 fail-closed（401），不得携带原因到响应。
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error)
}

// SessionCookieCleaner 由 Authenticator 可选实现：当 Cookie 会话缺失/无效/过期/吊销时
// （安全基线 §2.2：任一校验失败按未认证处理并清除 Cookie）由网关调用清除会话 Cookie。
// 混合凭据请求不调用；授权/CSRF 失败不调用。
type SessionCookieCleaner interface {
	ClearSessionCookie(w http.ResponseWriter, r *http.Request)
}

// ModuleGate 判定路由声明的 modules.* 是否开启（#58 等实现）。
// 返回 false 或任意错误都按关闭处理：认证前返回与未注册路由一致的 404。
type ModuleGate interface {
	Enabled(ctx context.Context, module string) (bool, error)
}

// RateLimitResult 是两阶段限流器的检查结果。
type RateLimitResult struct {
	Allowed    bool
	RetryAfter int   // 整数秒，拒绝时至少按 1 输出
	Err        error // 内部错误：按规格 fail-open（记录告警后放行）
}

// RateLimiter 是两阶段限流接口（#54 实现，生产默认 internal/ratelimit）：
//   - PreAuth 在模块门后、认证前按 IP/档位执行阶段一；
//   - Principal 在认证与 CSRF 后、授权前按主体执行阶段二（仅 api_default/tool）。
type RateLimiter interface {
	AllowPreAuth(ctx context.Context, r *http.Request, meta RouteMeta, info ClientInfo) RateLimitResult
	AllowPrincipal(ctx context.Context, r *http.Request, meta RouteMeta, principal Principal) RateLimitResult
}

// AuthAccountRateLimiter 是 RateLimiter 的可选扩展：在会话认证成功后、CSRF 后、
// 口令/TOTP 等凭据校验前，对 auth 档且 auth=session 的凭据端点补查账号档
// （账号键为会话用户 ID 哈希），仍属阶段一，绝不叠加 API 默认档。
type AuthAccountRateLimiter interface {
	AllowAuthAccount(ctx context.Context, r *http.Request, meta RouteMeta, principal Principal) RateLimitResult
}

// CSRFValidator 校验 CSRF token（#49/#54 实现；令牌格式与来源校验属其职责）。
// 返回 false 时网关返回 403 CSRF_FAILED；未注入实现时默认 fail-closed。
type CSRFValidator interface {
	Validate(ctx context.Context, r *http.Request, principal Principal) bool
}

// AuditEvent 是路由层拒绝/认证失败的可选审计钩子事件（#66 落库/映射）。
// Reason 只使用固定分类，不包含秘密或内部错误文案；ClientIP 为可信代理解析后的规范 IP。
// CredentialKind 仅为凭据类别枚举（api_key/machine_token/session/internal_token）；
// 不受支持的旧 X-API-Key 混合凭据按 mixed_credentials 审计但该字段留空。
// TokenPrefix 仅允许展示前 12 字符（cnx_ + 8），绝不携带完整令牌或哈希。
type AuditEvent struct {
	RequestID      string
	RouteID        string
	OperationID    string
	Outcome        string // auth_failed / denied / csrf_failed / elevation_denied / elevation_granted / allow
	Reason         string
	Principal      Principal
	ClientIP       string
	Elevation      Elevation
	CredentialKind string
	TokenPrefix    string
}

// AuditSink 接收路由层拒绝/认证失败事件；成功业务审计由 service 在事务内写入。
type AuditSink interface {
	Record(ctx context.Context, event AuditEvent)
}

// ErrorAuditSink 是 AuditSink 的 fail-closed 扩展：独立安全事件同步写入失败必须
// 向上返回错误，由网关返回 503（不得静默放行）。仅实现 AuditSink 的旧钩子按无错误对待。
type ErrorAuditSink interface {
	AuditSink
	RecordWithError(ctx context.Context, event AuditEvent) error
}

// ScopeSelection 是 /api/v1/access-surface 解析后的当前作用域。
type ScopeSelection struct {
	Kind   AccessScopeKind
	TeamID string
	EnvID  string
}

// AccessScopeKind 是访问面当前作用域类型。
type AccessScopeKind string

const (
	AccessScopePlatform    AccessScopeKind = "platform"
	AccessScopeTeam        AccessScopeKind = "team"
	AccessScopeEnvironment AccessScopeKind = "environment"
)

// AccessSurfaceDecision 是授权上下文对 /access-surface 的最小只读视图。
// EnvironmentScopeLevel 与 PermissionLevels 仅用于环境作用域（选中 env_id）：
// 前者表示任一单一通道可满足的最高环境范围级别（供无权限敏感路径检查），后者
// 把每个有效权限表达式映射到单一通道授予该权限时的最高环境范围级别；accesssurface
// 服务据此按路由级最小环境范围级别（与后端 RequiredScopeLevel 同一规则）过滤，
// 避免仅凭权限集合把 environment:read 误放到要求 environment:manage 的敏感页面。
type AccessSurfaceDecision struct {
	HasPlatformRole       bool
	ScopeAllowed          bool
	Permissions           []string // 有效权限表达式（可含 "*"）；nil/空表示无权限
	EnvironmentScopeLevel authz.ScopeLevel
	PermissionLevels      map[string]authz.ScopeLevel
}

// Authorizer 是路由级授权与访问面决策接口（#57/#58 实现）。
// 路由级 permission 非空、需要环境/团队/对象范围判定或路由声明 elevation=required 时，
// 网关调用 Authorize；返回 *core.Error 可表达 403 Forbidden 或防枚举 404 NotFound；
// 任何其它错误按 403 fail-closed。对 elevation=required 路由：先按 permission/通道/范围
// 照常授权；用户会话还须验证 platform_admin 平台管理员资格（非管理员返回 403，不泄露
// 权限细节）。API Key/机器凭据不要求会话或 platform_admin 资格，但仍先完成 permission
// 授权；permission 通过后由网关的 elevation 阶段返回 ELEVATION_REQUIRED（不在此提前
// 返回 ELEVATION_REQUIRED，也不因 elevation 跳过 permission 授权）。
type Authorizer interface {
	Authorize(ctx context.Context, r *http.Request, meta RouteMeta, principal Principal) error
	AccessSurface(ctx context.Context, r *http.Request, sel ScopeSelection, principal Principal) (AccessSurfaceDecision, error)
}

// GateServices 汇总路由网关可注入的下游服务。未设置的字段遵循：
// 认证/授权/模块门控 fail-closed；CSRF 校验未注入时失败。
// RateLimiter 在低层 Registry 中未注入时不计数（仅供直接装配 Registry 的单元/契约测试）；
// 生产 server/app 组合根默认注入真实 internal/ratelimit 实现，并在启动时强制校验非 nil
// 限流器（显式 nil/typed nil fail-closed），避免生产无上限流。
type GateServices struct {
	Authenticator Authenticator
	Authorizer    Authorizer
	ModuleGate    ModuleGate
	RateLimiter   RateLimiter
	CSRFValidator CSRFValidator
	AuditSink     AuditSink
}

// Elevation 是校验通过的 break-glass 请求上下文（仅当次请求有效）。
type Elevation struct {
	Reason  string
	Seconds int
}

const (
	sessionCookieName      = "__Host-containix_session"
	preAuthCookieName      = "__Host-containix_preauth"
	verifyMFARouteID       = "api.auth.verify_mfa"
	pageVerifyMFARouteID   = "page.auth.login.mfa.post"
	internalTokenHeader    = "X-Containix-Internal-Token"
	legacyAPIKeyHeader     = "X-API-Key"
	elevationReasonHeader  = "X-Containix-Elevation-Reason"
	elevationSecondsHeader = "X-Containix-Elevation-Seconds"
	defaultElevationSecs   = 300
	maxElevationSecs       = 900
	maxElevationReason     = 200
)

type routeMetaKey struct{}
type principalKey struct{}
type servicesKey struct{}
type originPolicyKey struct{}
type elevationKey struct{}
type sessionClearedKey struct{}

// SessionClearedFromContext 报告网关是否已因会话失效/无效清除了浏览器会话与 CSRF Cookie。
// 页面渲染器据此轮换并重发预认证 CSRF Cookie，避免页面隐藏字段与浏览器 Cookie 不一致。
func SessionClearedFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	cleared, _ := ctx.Value(sessionClearedKey{}).(bool)
	return cleared
}

// RouteMetaFromContext 返回已匹配路由的元数据（未经注册表匹配时返回 false）。
func RouteMetaFromContext(ctx context.Context) (RouteMeta, bool) {
	if ctx == nil {
		return RouteMeta{}, false
	}
	m, ok := ctx.Value(routeMetaKey{}).(RouteMeta)
	return m, ok
}

// PrincipalFromContext 返回认证后的主体；未通过认证或公开匿名请求返回 false。
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// ServicesFromContext 返回构造注册表时注入的网关服务。
func ServicesFromContext(ctx context.Context) GateServices {
	if ctx == nil {
		return GateServices{}
	}
	s, _ := ctx.Value(servicesKey{}).(GateServices)
	return s
}

// OriginPolicyFromContext 返回与注册表配置一致的 Origin 策略。
func OriginPolicyFromContext(ctx context.Context) OriginPolicy {
	if ctx == nil {
		return OriginPolicy{}
	}
	p, _ := ctx.Value(originPolicyKey{}).(OriginPolicy)
	return p
}

// ElevationFromContext 返回校验通过的 break-glass 上下文。
func ElevationFromContext(ctx context.Context) (Elevation, bool) {
	if ctx == nil {
		return Elevation{}, false
	}
	e, ok := ctx.Value(elevationKey{}).(Elevation)
	return e, ok
}

func contextWithRouteMeta(ctx context.Context, meta RouteMeta) context.Context {
	return context.WithValue(ctx, routeMetaKey{}, meta)
}

func contextWithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func contextWithServices(ctx context.Context, s GateServices) context.Context {
	return context.WithValue(ctx, servicesKey{}, s)
}

func contextWithOriginPolicy(ctx context.Context, p OriginPolicy) context.Context {
	return context.WithValue(ctx, originPolicyKey{}, p)
}

func contextWithElevation(ctx context.Context, e Elevation) context.Context {
	return context.WithValue(ctx, elevationKey{}, e)
}

type gateEnv struct {
	logger      *slog.Logger
	origin      OriginPolicy
	crossOrigin *http.CrossOriginProtection
	services    GateServices
}

func newGateEnv(opts RegistryOptions) *gateEnv {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	origin := OriginPolicy{PublicOrigin: opts.PublicOrigin}
	cop := http.NewCrossOriginProtection()
	if opts.PublicOrigin != "" {
		if normalized, ok := NormalizeOrigin(strings.TrimSuffix(opts.PublicOrigin, "/")); ok {
			_ = cop.AddTrustedOrigin(normalized)
		}
	}
	env := &gateEnv{logger: logger, origin: origin, crossOrigin: cop, services: opts.Services}
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 作为附加层被调用时与网关 CSRF 分支保持同一 403 外壳/HTML/纯文本映射。
		setRequestError(r, "denied", string(core.CodeCSRFailed))
		WriteError(w, r, core.New(core.CodeCSRFailed), RequestID(r.Context()))
	}))
	return env
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func (g *gateEnv) serve(w http.ResponseWriter, r *http.Request, meta RouteMeta, handler http.Handler) {
	// verify-mfa 的预认证 Cookie 在成功/失败/过期后都必须清除；网关在进入 handler
	// 之前产生的 4xx（CSRF/Origin 403、限流 429 等）也要下发删除 Cookie。handler
	// 已自行写出删除 Cookie 时包装器不重复追加。
	if isVerifyMFARoute(meta.ID) {
		w = &preAuthFailureCookieWriter{ResponseWriter: w}
	}
	ctx := contextWithServices(r.Context(), g.services)
	ctx = contextWithOriginPolicy(ctx, g.origin)
	ctx = contextWithRouteMeta(ctx, meta)
	r = r.WithContext(ctx)

	// 1. 模块门控：在认证与限流之前，关闭或设置不可读返回与未注册路由一致的 404。
	if meta.Module != "" {
		enabled := false
		if g.services.ModuleGate != nil {
			ok, err := g.services.ModuleGate.Enabled(r.Context(), meta.Module)
			if err == nil {
				enabled = ok
			}
		}
		if !enabled {
			g.writeGateError(w, r, core.New(core.CodeNotFound), "")
			return
		}
	}

	// 2. 阶段一预认证限流（按 IP 档位；探针/SSE/WS/internal/只读页面豁免）。
	if meta.RateLimit != MetaRateLimitExempt {
		if appErr := g.checkPreAuthRateLimit(r, meta); appErr != nil {
			g.writeGateError(w, r, appErr, "rate_limited")
			return
		}
	}

	// 3. 认证（混合凭据/缺失/无效一律 401；HTML 整页 GET 可 303 登录）。
	principal, appErr := g.authenticate(r, meta)
	if appErr != nil {
		mixed := errors.Is(appErr, errMixedCredentials)
		if g.clearInvalidSessionCookie(w, r, meta) {
			r = r.WithContext(context.WithValue(r.Context(), sessionClearedKey{}, true))
		}
		// 安全基线 §4：仅对格式合法且实际到达凭据校验的凭据写逐次失败事件；
		// 缺失/非法格式不写审计（仅按 §8.3 走结构化日志/指标与统一 401）。
		if meta.HasAuditToken(AuditTokenAuth) || meta.HasAuditToken(AuditTokenDenial) {
			if reason, credKind, tokenPrefix, shouldAudit := authFailureAuditReason(r, meta); shouldAudit {
				if auditErr := g.audit(r, meta, principal, "auth_failed", reason, Elevation{}, credKind, tokenPrefix); auditErr != nil {
					g.writeGateError(w, r, core.New(core.CodeServiceUnavailable), "error")
					return
				}
			}
		}
		g.writeUnauthenticated(w, r, meta, mixed)
		return
	}
	if principal.Authenticated() {
		r = r.WithContext(contextWithPrincipal(r.Context(), principal))
		if st := StateFromContext(r.Context()); st != nil {
			st.SetActor(principal.ActorType, principal.ActorID)
		}
	} else if meta.Auth == MetaAuthPublic {
		// 公开路由（含登录/登出）携带的会话 Cookie 无效时按匿名处理并清除残留 Cookie。
		if g.clearInvalidSessionCookie(w, r, meta) {
			r = r.WithContext(context.WithValue(r.Context(), sessionClearedKey{}, true))
		}
	}

	// 4. CSRF/Origin：仅 csrf=required 的非安全方法；API Key 生效认证跳过 CSRF。
	if meta.CSRF == MetaCSRFRequired && IsUnsafeMethod(meta.Method) {
		skip := false
		if isLogoutRoute(meta.ID) && !principal.Authenticated() {
			skip = true // ADR 0016 无有效会话登出幂等例外（API 204；页面清 Cookie 并跳登录）
		}
		if principal.Method == AuthMethodAPIKey || principal.Method == AuthMethodMachineToken || principal.Method == AuthMethodInternalToken {
			skip = true // Bearer API Key/机器凭据不使用 Cookie，不做 CSRF
		}
		if !skip {
			if csrfErr, reason := g.checkCSRFOrigin(r, principal); csrfErr != nil {
				// 专属上限路由的表单解析因 MaxBytesError 失败：这不是 CSRF 攻击，
				// 交由 handler 按端点响应面返回本地化 413（不改变任何服务端状态）。
				if BodyLimitOverridden(r.Context()) && RequestBodyTooLarge(r.Context()) {
					if st := StateFromContext(r.Context()); st != nil {
						st.SetOutcome("rejected")
						st.SetErrorCode(string(core.CodePayloadTooLarge))
					}
				} else {
					if meta.HasAuditToken(AuditTokenDenial) {
						if auditErr := g.audit(r, meta, principal, "csrf_failed", reason, Elevation{}, "", ""); auditErr != nil {
							g.writeGateError(w, r, core.New(core.CodeServiceUnavailable), "error")
							return
						}
					}
					g.writeGateError(w, r, csrfErr, "denied")
					return
				}
			}
		}
	}

	// 4a. 有会话的凭据端点（auth=session 且 rate_limit=auth）：会话认证与
	// CSRF 后、口令/TOTP 凭据校验前补查账号档（账号键为会话用户 ID 哈希），
	// 仍属阶段一；认证档不叠加 API 默认档（阶段二不适用于 auth 档）。
	if meta.RateLimit == MetaRateLimitAuth && meta.Auth == MetaAuthSession && principal.Authenticated() {
		if appErr := g.checkAuthAccountRateLimit(r, meta, principal); appErr != nil {
			g.writeGateError(w, r, appErr, "rate_limited")
			return
		}
	}

	// 4b. SSE/WS 握手语义：仅同源 Cookie 会话（WS 机器端点例外不要求 Origin）；
	// 在认证与 CSRF/Origin 之后、授权之前校验，失败 401/403 不进入授权/handler。
	if meta.Surface == MetaSurfaceSSE || meta.Surface == MetaSurfaceWS {
		var streamErr *core.Error
		var reason string
		if meta.Surface == MetaSurfaceSSE {
			streamErr, reason = validateSSEHandshake(r, meta, principal)
		} else {
			streamErr, reason = validateWSHandshake(r, meta, principal)
		}
		if streamErr != nil {
			if meta.HasAuditToken(AuditTokenDenial) {
				if auditErr := g.audit(r, meta, principal, "denied", reason, Elevation{}, "", ""); auditErr != nil {
					g.writeGateError(w, r, core.New(core.CodeServiceUnavailable), "error")
					return
				}
			}
			outcome := "denied"
			if streamErr.Code == core.CodeUnauthenticated {
				outcome = "auth_failed"
			}
			g.writeGateError(w, r, streamErr, outcome)
			return
		}
	}

	// 5. 阶段二主体限流：认证与 CSRF 后、授权前；仅 /api/v1 的 api_default/tool 且已认证主体。
	if principal.Authenticated() && stageTwoRateLimitApplies(meta) {
		if appErr := g.checkPrincipalRateLimit(r, meta, principal); appErr != nil {
			g.writeGateError(w, r, appErr, "rate_limited")
			return
		}
	}

	// 6. 授权：路由级 permission + 范围/通道/对象判定（授权引擎实现）；
	// elevation=required 路由也进入授权，由授权引擎校验 platform_admin 资格。
	if needsRouteAuthorization(meta) {
		if g.services.Authorizer == nil {
			if meta.HasAuditToken(AuditTokenDenial) {
				if auditErr := g.audit(r, meta, principal, "denied", "authorizer_unavailable", Elevation{}, "", ""); auditErr != nil {
					g.writeGateError(w, r, core.New(core.CodeServiceUnavailable), "error")
					return
				}
			}
			g.writeGateError(w, r, core.New(core.CodeForbidden), "denied")
			return
		}
		if err := g.services.Authorizer.Authorize(r.Context(), r, meta, principal); err != nil {
			appErr := asCoreError(err, core.New(core.CodeForbidden))
			reason := "forbidden"
			if appErr != nil && appErr.Code == core.CodeNotFound {
				reason = "object_denied" // 对象层 404 内部审计，响应仍统一防枚举
			}
			if meta.HasAuditToken(AuditTokenDenial) {
				if auditErr := g.audit(r, meta, principal, "denied", reason, Elevation{}, "", ""); auditErr != nil {
					g.writeGateError(w, r, core.New(core.CodeServiceUnavailable), "error")
					return
				}
			}
			g.writeGateError(w, r, appErr, "denied")
			return
		}
	}

	// 7. break-glass elevation 附加确认：仅在授权通过后执行；不跳过认证/CSRF/授权/模块门控；
	// API Key/机器凭据即使携带头也返回 ELEVATION_REQUIRED。
	if meta.Elevation == MetaElevationRequired {
		elev, elevErr, reason := validateElevation(r, principal)
		if elevErr != nil {
			if meta.HasAuditToken(AuditTokenDenial) {
				if auditErr := g.audit(r, meta, principal, "elevation_denied", reason, Elevation{}, "", ""); auditErr != nil {
					g.writeGateError(w, r, core.New(core.CodeServiceUnavailable), "error")
					return
				}
			}
			g.writeGateError(w, r, elevErr, "denied")
			return
		}
		if meta.HasAuditToken(AuditTokenSuccess) || meta.HasAuditToken(AuditTokenAuth) {
			if auditErr := g.audit(r, meta, principal, "elevation_granted", "", elev, "", ""); auditErr != nil {
				g.writeGateError(w, r, core.New(core.CodeServiceUnavailable), "error")
				return
			}
		}
		r = r.WithContext(contextWithElevation(r.Context(), elev))
	}

	handler.ServeHTTP(w, r)
}

// preAuthFailureCookieWriter 为 verify-mfa 路由包装响应写入：任何 >=400 的失败
// 响应在写出头之前追加删除 __Host-containix_preauth 的 Set-Cookie（保持
// HttpOnly/Secure/SameSite=Lax/Path=/ 与 Max-Age<0/Expires 1970 持久化回落语义）；
// 若 handler 已写出同名删除指令则不重复追加。仅增删 Cookie，不改状态码、缓存头或
// 认证挑战头。
type preAuthFailureCookieWriter struct {
	http.ResponseWriter
	cleared bool
}

func (w *preAuthFailureCookieWriter) clearPreAuthCookie() {
	if w == nil || w.cleared {
		return
	}
	w.cleared = true
	for _, value := range w.Header().Values("Set-Cookie") {
		if strings.HasPrefix(value, preAuthCookieName+"=") {
			return
		}
	}
	http.SetCookie(w.ResponseWriter, &http.Cookie{
		Name:     preAuthCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0).UTC(),
	})
}

func (w *preAuthFailureCookieWriter) WriteHeader(code int) {
	if code >= http.StatusBadRequest {
		w.clearPreAuthCookie()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *preAuthFailureCookieWriter) Write(p []byte) (int, error) {
	return w.ResponseWriter.Write(p)
}

func (w *preAuthFailureCookieWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func needsRouteAuthorization(meta RouteMeta) bool {
	if meta.Permission != "" || meta.Elevation == MetaElevationRequired {
		return true
	}
	switch meta.Scope {
	case MetaScopeTeam, MetaScopeEnvironment, MetaScopeObject:
		return true
	default:
		return false
	}
}

// stageTwoRateLimitApplies 将阶段二主体限流限定到 /api/v1 路由（API/machine；SSE/WS
// 由元数据校验强制 exempt，不计数）；页面/片段写路由仅受阶段一 IP 档约束。
func stageTwoRateLimitApplies(meta RouteMeta) bool {
	if meta.RateLimit != MetaRateLimitAPIDefault && meta.RateLimit != MetaRateLimitTool {
		return false
	}
	return strings.HasPrefix(meta.Path, "/api/v1/")
}

func (g *gateEnv) authenticate(r *http.Request, meta RouteMeta) (Principal, error) {
	if hasMixedCredentials(r) {
		return Principal{}, errMixedCredentials
	}
	switch meta.Auth {
	case MetaAuthNone:
		return Principal{}, nil
	case MetaAuthPublic:
		// 公开路由可选解析已有会话（供登出等需判断是否有效会话的场景）；
		// 无效/过期会话按匿名处理，不阻止公开页面/登录流程。
		if hasSessionCookie(r) && g.services.Authenticator != nil {
			p, err := g.services.Authenticator.Authenticate(r.Context(), r, meta, AuthMethodSession)
			if err == nil && p.Method == AuthMethodSession {
				return finishPrincipal(p), nil
			}
		}
		return Principal{}, nil
	case MetaAuthSession:
		return g.authenticateMode(r, meta, AuthMethodSession)
	case MetaAuthAPIKey:
		return g.authenticateMode(r, meta, AuthMethodAPIKey)
	case MetaAuthSessionOrAPIKey:
		cookie := hasSessionCookie(r)
		bearer := hasAuthorizationHeader(r)
		switch {
		case cookie && bearer:
			return Principal{}, ErrUnauthenticated
		case cookie:
			return g.authenticateMode(r, meta, AuthMethodSession)
		case bearer:
			return g.authenticateMode(r, meta, AuthMethodAPIKey)
		default:
			return Principal{}, ErrUnauthenticated
		}
	case MetaAuthMachineToken:
		return g.authenticateMode(r, meta, AuthMethodMachineToken)
	case MetaAuthInternalToken:
		return g.authenticateMode(r, meta, AuthMethodInternalToken)
	case MetaAuthOpsToken:
		return g.authenticateMode(r, meta, AuthMethodOpsToken)
	default:
		return Principal{}, ErrUnauthenticated
	}
}

func (g *gateEnv) authenticateMode(r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
	if g.services.Authenticator == nil {
		return Principal{}, ErrUnauthenticated
	}
	p, err := g.services.Authenticator.Authenticate(r.Context(), r, meta, mode)
	if err != nil || p.Method != mode {
		return Principal{}, ErrUnauthenticated
	}
	return finishPrincipal(p), nil
}

func finishPrincipal(p Principal) Principal {
	if p.PrincipalID == "" {
		p.PrincipalID = p.ActorID
	}
	return p
}

func hasSessionCookie(r *http.Request) bool {
	if r == nil {
		return false
	}
	_, err := r.Cookie(sessionCookieName)
	return err == nil
}

// clearInvalidSessionCookie 仅在会话 Cookie 实际参与本次认证判定时通知可选清理器清除 Cookie：
//   - auth=public：公开路由携带的残留/无效会话 Cookie 需清理；
//   - auth=session：会话 Cookie 是唯一凭据；
//   - auth=session_or_api_key：仅当本次选择 Cookie 路径（无 Authorization/混合凭据）时；
//   - auth=api_key/machine_token/internal_token/ops_token/none：会话 Cookie 未参与认证，
//     不得因这些路由的认证失败误清有效会话/CSRF Cookie（例如带会话 Cookie 访问 /metrics）。
func (g *gateEnv) clearInvalidSessionCookie(w http.ResponseWriter, r *http.Request, meta RouteMeta) bool {
	if g == nil || g.services.Authenticator == nil || r == nil {
		return false
	}
	if !sessionCookieChecked(r, meta) {
		return false
	}
	cleaner, ok := g.services.Authenticator.(SessionCookieCleaner)
	if !ok || cleaner == nil {
		return false
	}
	cleaner.ClearSessionCookie(w, r)
	return true
}

func isVerifyMFARoute(id string) bool {
	return id == verifyMFARouteID || id == pageVerifyMFARouteID
}

func isLogoutRoute(id string) bool {
	switch id {
	case "api.auth.logout", "api.auth.logout_all", "page.auth.logout", "page.auth.logout_all":
		return true
	default:
		return false
	}
}

func sessionCookieChecked(r *http.Request, meta RouteMeta) bool {
	if !hasSessionCookie(r) || hasMixedCredentials(r) {
		return false
	}
	switch meta.Auth {
	case MetaAuthPublic, MetaAuthSession:
		return true
	case MetaAuthSessionOrAPIKey:
		return !hasAuthorizationHeader(r)
	default:
		return false
	}
}

func hasAuthorizationHeader(r *http.Request) bool {
	if r == nil {
		return false
	}
	return len(r.Header.Values("Authorization")) > 0
}

func hasMixedCredentials(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !hasSessionCookie(r) {
		return false
	}
	if hasAuthorizationHeader(r) {
		return true
	}
	if len(r.Header.Values(internalTokenHeader)) > 0 {
		return true
	}
	// X-API-Key 不是受支持的凭据载体，但与会话 Cookie 同时出现时同样按混合凭据拒绝。
	return len(r.Header.Values(legacyAPIKeyHeader)) > 0
}

func (g *gateEnv) writeUnauthenticated(w http.ResponseWriter, r *http.Request, meta RouteMeta, mixed bool) {
	state := StateFromContext(r.Context())
	if meta.Surface == MetaSurfacePage {
		if r.Method == http.MethodGet && !isHTMXRequest(r) && !mixed {
			// 非 htmx 整页 GET 未认证：303 到同源登录页（return_to 严格校验）。
			if state != nil {
				state.SetOutcome("auth_failed")
				state.SetErrorCode("UNAUTHENTICATED")
				state.MarkNonRoutine()
			}
			w.Header().Set("Location", core.LoginRedirectPath(r.URL.RequestURI()))
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Vary", "HX-Request, HX-Request-Type")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		g.writeGateError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
		return
	}
	appErr := core.New(core.CodeUnauthenticated)
	if bearerAcceptsChallenge(meta) {
		appErr = core.New(core.CodeUnauthenticated, core.WithBearerChallenge())
	}
	g.writeGateError(w, r, appErr, "auth_failed")
}

func bearerAcceptsChallenge(meta RouteMeta) bool {
	switch meta.Auth {
	case MetaAuthAPIKey, MetaAuthSessionOrAPIKey, MetaAuthMachineToken, MetaAuthOpsToken:
		return true
	default:
		return false
	}
}

func (g *gateEnv) checkCSRFOrigin(r *http.Request, principal Principal) (*core.Error, string) {
	expected := g.origin.ExpectedOrigin(r)
	if g.origin.Check(r) == OriginMismatch {
		return core.New(core.CodeCSRFailed), "origin_mismatch"
	}
	// Fetch Metadata 显式拒绝 cross-site/same-site（不因配置公开源受信而豁免）。
	if !FetchMetadataSameOrigin(r) {
		return core.New(core.CodeCSRFailed), "fetch_metadata_cross_origin"
	}
	if g.crossOrigin != nil {
		// 标准库 CrossOriginProtection 作为 Fetch Metadata/Origin 附加层。期望源已由
		// OriginPolicy 严格校验（含 PublicOrigin/可信代理解析）；旧版浏览器或无 Origin
		// 场景下其 Host 比较可能因默认端口/可信代理 Host 差异误报，因此以已校验的
		// 期望源构造检查请求，确保附加层只拒绝 cross-site/mismatched Origin 而不误伤
		// 受信代理后的合法同源请求。
		if err := g.crossOrigin.Check(crossOriginCheckRequest(r, expected)); err != nil {
			return core.New(core.CodeCSRFailed), "origin_mismatch"
		}
	}
	if g.services.CSRFValidator == nil {
		return core.New(core.CodeCSRFailed), "csrf_validator_unavailable"
	}
	if !g.services.CSRFValidator.Validate(r.Context(), r, principal) {
		return core.New(core.CodeCSRFailed), "csrf_invalid"
	}
	return nil, ""
}

// crossOriginCheckRequest 返回用于标准库 CrossOriginProtection 的请求视图：
// 保留原始 Sec-Fetch-Site/其他头部；当期望源可解析时把 Host/Origin 对齐到
// 已严格校验的规范化期望源（仅用于附加层，不改变上游请求与该层之外的 Origin 校验）。
func crossOriginCheckRequest(r *http.Request, expected string) *http.Request {
	if r == nil || expected == "" {
		return r
	}
	u, err := url.Parse(expected)
	if err != nil || u.Host == "" {
		return r
	}
	clone := new(http.Request)
	*clone = *r
	clone.Header = r.Header.Clone()
	clone.Host = u.Host
	if r.Header.Values("Origin") != nil {
		clone.Header.Set("Origin", expected)
	}
	return clone
}

func (g *gateEnv) checkPreAuthRateLimit(r *http.Request, meta RouteMeta) *core.Error {
	if meta.RateLimit == MetaRateLimitExempt || g.services.RateLimiter == nil {
		return nil
	}
	info, _ := ClientInfoFromContext(r.Context())
	result := g.services.RateLimiter.AllowPreAuth(r.Context(), r, meta, info)
	if result.Err != nil {
		g.logRateLimiterError(meta, "pre_auth")
		return nil // 限流器内部错误按规格 fail-open
	}
	if !result.Allowed {
		return rateLimitError(result.RetryAfter)
	}
	return nil
}

func (g *gateEnv) checkPrincipalRateLimit(r *http.Request, meta RouteMeta, principal Principal) *core.Error {
	if g.services.RateLimiter == nil {
		return nil
	}
	result := g.services.RateLimiter.AllowPrincipal(r.Context(), r, meta, principal)
	if result.Err != nil {
		g.logRateLimiterError(meta, "principal")
		return nil
	}
	if !result.Allowed {
		return rateLimitError(result.RetryAfter)
	}
	return nil
}

func (g *gateEnv) checkAuthAccountRateLimit(r *http.Request, meta RouteMeta, principal Principal) *core.Error {
	limiter, ok := g.services.RateLimiter.(AuthAccountRateLimiter)
	if !ok || limiter == nil {
		return nil
	}
	result := limiter.AllowAuthAccount(r.Context(), r, meta, principal)
	if result.Err != nil {
		g.logRateLimiterError(meta, "auth_account")
		return nil // 限流器内部错误按规格 fail-open
	}
	if !result.Allowed {
		return rateLimitError(result.RetryAfter)
	}
	return nil
}

func (g *gateEnv) logRateLimiterError(meta RouteMeta, phase string) {
	g.logger.Warn("rate limiter error; failing open",
		"event", "http.rate_limit_error",
		"error_class", "limiter_unavailable",
		"phase", phase,
		"route_id", meta.ID,
	)
}

func rateLimitError(retryAfter int) *core.Error {
	if retryAfter < 1 {
		retryAfter = 1
	}
	return core.New(core.CodeRateLimitExceeded, core.WithRetryAfter(retryAfter))
}

func validateElevation(r *http.Request, principal Principal) (Elevation, *core.Error, string) {
	if principal.Method != AuthMethodSession {
		return Elevation{}, core.New(core.CodeElevationRequired), "not_session"
	}
	reasonValues := r.Header.Values(elevationReasonHeader)
	if len(reasonValues) != 1 {
		return Elevation{}, core.New(core.CodeElevationRequired), "reason_missing_or_invalid"
	}
	reason := strings.TrimSpace(reasonValues[0])
	if reason == "" {
		return Elevation{}, core.New(core.CodeElevationRequired), "reason_missing_or_invalid"
	}
	runes := []rune(reason)
	if len(runes) > maxElevationReason {
		return Elevation{}, core.New(core.CodeElevationRequired), "reason_missing_or_invalid"
	}
	for _, rn := range runes {
		if !unicode.IsPrint(rn) {
			return Elevation{}, core.New(core.CodeElevationRequired), "reason_missing_or_invalid"
		}
	}
	seconds := defaultElevationSecs
	if values := r.Header.Values(elevationSecondsHeader); len(values) > 0 {
		if len(values) != 1 {
			return Elevation{}, core.New(core.CodeElevationRequired), "seconds_invalid"
		}
		raw := values[0]
		if raw == "" {
			return Elevation{}, core.New(core.CodeElevationRequired), "seconds_invalid"
		}
		n := 0
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c < '0' || c > '9' {
				return Elevation{}, core.New(core.CodeElevationRequired), "seconds_invalid"
			}
			n = n*10 + int(c-'0')
			if n > maxElevationSecs {
				return Elevation{}, core.New(core.CodeElevationRequired), "seconds_invalid"
			}
		}
		if n < 1 {
			return Elevation{}, core.New(core.CodeElevationRequired), "seconds_invalid"
		}
		seconds = n
	}
	return Elevation{Reason: reason, Seconds: seconds}, nil, ""
}

// authFailureAuditReason 仅对格式合法且到达凭据校验的凭据返回固定原因分类、
// 凭据类别与展示前缀（前 12 字符，仅 API Key）；缺失/畸形格式不写逐次审计。
func authFailureAuditReason(r *http.Request, meta RouteMeta) (reason, credKind, tokenPrefix string, shouldAudit bool) {
	if r == nil {
		return "", "", "", false
	}
	// 混合凭据（含会话 Cookie 与 Authorization/内部令牌/X-API-Key 同时出现）：
	// 按安全基线 §4 区分凭据类别与展示前缀；仅格式合法的 Bearer API Key 记 api_key，
	// 机器/内部令牌映射到对应类别，畸形/空载体不写逐次审计，绝不误记 invalid_session。
	if hasMixedCredentials(r) {
		if token, ok := ParseBearerToken(r); ok {
			switch {
			case IsValidAPIKeyToken(token):
				return "mixed_credentials", "api_key", displayTokenPrefix(token), true
			case IsValidMachineToken(token):
				return "mixed_credentials", "machine_token", "", true
			}
		}
		if _, ok := SingleHeaderNonEmpty(r, internalTokenHeader); ok {
			return "mixed_credentials", "internal_token", "", true
		}
		if _, ok := SingleHeaderNonEmpty(r, legacyAPIKeyHeader); ok {
			return "mixed_credentials", "", "", true
		}
		return "", "", "", false
	}
	switch meta.Auth {
	case MetaAuthSession:
		if cookie, err := r.Cookie(sessionCookieName); err == nil && IsValidSessionToken(cookie.Value) {
			return "invalid_session", "session", "", true
		}
	case MetaAuthAPIKey:
		if token, ok := ParseBearerToken(r); ok && IsValidAPIKeyToken(token) {
			return "invalid_api_key", "api_key", displayTokenPrefix(token), true
		}
	case MetaAuthSessionOrAPIKey:
		if cookie, err := r.Cookie(sessionCookieName); err == nil {
			if IsValidSessionToken(cookie.Value) {
				return "invalid_session", "session", "", true
			}
			return "", "", "", false
		}
		if token, ok := ParseBearerToken(r); ok && IsValidAPIKeyToken(token) {
			return "invalid_api_key", "api_key", displayTokenPrefix(token), true
		}
	case MetaAuthMachineToken:
		if token, ok := ParseBearerToken(r); ok && IsValidMachineToken(token) {
			return "invalid_machine_token", "machine_token", "", true
		}
	case MetaAuthInternalToken:
		if _, ok := SingleHeaderNonEmpty(r, internalTokenHeader); ok {
			return "invalid_internal_token", "internal_token", "", true
		}
	}
	return "", "", "", false
}

// displayTokenPrefix 返回安全基线 §1 规定的展示前缀（前 12 字符：cnx_ + 8）；
// 绝不输出完整令牌或哈希。
func displayTokenPrefix(token string) string {
	const displayPrefixLen = 12
	if len(token) <= displayPrefixLen {
		return token
	}
	return token[:displayPrefixLen]
}

func (g *gateEnv) audit(r *http.Request, meta RouteMeta, principal Principal, outcome, reason string, elev Elevation, credKind, tokenPrefix string) error {
	if g.services.AuditSink == nil {
		return nil
	}
	clientIP, _ := ClientInfoFromContext(r.Context())
	ev := AuditEvent{
		RequestID:      RequestID(r.Context()),
		RouteID:        meta.ID,
		OperationID:    meta.OperationID,
		Outcome:        outcome,
		Reason:         reason,
		Principal:      principal,
		ClientIP:       clientIP.IPString(),
		Elevation:      elev,
		CredentialKind: credKind,
		TokenPrefix:    displayTokenPrefix(tokenPrefix),
	}
	if sink, ok := g.services.AuditSink.(ErrorAuditSink); ok {
		return sink.RecordWithError(r.Context(), ev)
	}
	g.services.AuditSink.Record(r.Context(), ev)
	return nil
}

func (g *gateEnv) writeGateError(w http.ResponseWriter, r *http.Request, appErr *core.Error, outcome string) {
	if outcome != "" {
		if st := StateFromContext(r.Context()); st != nil {
			st.SetOutcome(outcome)
		}
	}
	WriteError(w, r, appErr, RequestID(r.Context()))
}

func setRequestError(r *http.Request, outcome, code string) {
	if st := StateFromContext(r.Context()); st != nil {
		if outcome != "" {
			st.SetOutcome(outcome)
		}
		if code != "" {
			st.SetErrorCode(code)
		}
		st.MarkNonRoutine()
	}
}

// isHTMXRequest 报告请求是否由 htmx 发出（仅判断 HX-Request: true）。
func isHTMXRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("HX-Request")), "true")
}
