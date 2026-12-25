package api

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

// AccessSurfaceData 是 GET /api/v1/access-surface 的 data 响应（API 契约 §8.5）。
type AccessSurfaceData struct {
	Scope       string                  `json:"scope"`
	TeamID      *string                 `json:"team_id"`
	EnvID       *string                 `json:"env_id"`
	Allowed     []string                `json:"allowed"`
	Permissions []string                `json:"permissions"`
	Menu        []AccessSurfaceMenuItem `json:"menu"`
}

// AccessSurfaceMenuItem 是可访问页面菜单项（只来自注册表 surface=page 的 GET 路由）。
type AccessSurfaceMenuItem struct {
	ID         string `json:"id"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Module     string `json:"module"`
	Permission string `json:"permission"`
	Scope      string `json:"scope"`
}

func accessSurfaceHandler(reg *httpx.Registry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := httpx.PrincipalFromContext(r.Context())
		if !ok || !principal.Authenticated() {
			// 直接绕过网关调用 handler 时同样 fail-closed（正常路径由认证网关拦截）。
			appErr := core.New(core.CodeUnauthenticated, core.WithBearerChallenge())
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if appErr, reason := checkAccessSurfaceOrigin(r); appErr != nil {
			recordAccessSurfaceDenial(r, reason)
			writeAccessSurfaceError(w, r, appErr, "denied")
			return
		}
		sel, fieldErrs, err := parseAccessSurfaceScope(r)
		if err != nil {
			fieldErrs = []core.FieldError{{
				Field:   "query",
				Code:    core.FieldInvalidFormat,
				Message: "invalid query string",
			}}
		}
		if len(fieldErrs) > 0 {
			writeAccessSurfaceError(w, r, core.ValidationError(fieldErrs...), "")
			return
		}
		services := httpx.ServicesFromContext(r.Context())
		var decision httpx.AccessSurfaceDecision
		if services.Authorizer != nil {
			d, authzErr := services.Authorizer.AccessSurface(r.Context(), r, sel, principal)
			if authzErr != nil {
				appErr, ok := core.AsError(authzErr)
				if !ok {
					appErr = core.New(core.CodeForbidden)
				}
				recordAccessSurfaceDenial(r, "access_surface_forbidden")
				writeAccessSurfaceError(w, r, appErr, "denied")
				return
			}
			decision = d
		}
		switch sel.Kind {
		case httpx.AccessScopePlatform:
			if !decision.HasPlatformRole {
				fieldErr := core.FieldError{
					Field:   "team_id",
					Code:    core.FieldRequired,
					Message: "platform scope requires a platform role or an explicit team_id/env_id selector",
				}
				writeAccessSurfaceError(w, r, core.ValidationError(fieldErr), "")
				return
			}
		default:
			if !decision.ScopeAllowed {
				recordAccessSurfaceDenial(r, "scope_forbidden")
				writeAccessSurfaceError(w, r, core.New(core.CodeForbidden), "denied")
				return
			}
		}

		permissions := normalizePermissions(decision.Permissions)
		allowed := make([]string, 0, 8)
		menu := make([]AccessSurfaceMenuItem, 0, 2)
		for _, route := range reg.Snapshot() {
			switch route.Surface {
			case httpx.MetaSurfacePage, httpx.MetaSurfaceFragment, httpx.MetaSurfaceAPI,
				httpx.MetaSurfaceSSE, httpx.MetaSurfaceWS:
			default:
				continue // machine/internal/probe 不进入 UI 访问面
			}
			if route.Module != "" {
				if services.ModuleGate == nil {
					continue // 未注入模块门控按关闭 fail-closed，不暴露条目
				}
				enabled, gateErr := services.ModuleGate.Enabled(r.Context(), route.Module)
				if gateErr != nil || !enabled {
					continue
				}
			}
			if route.Permission != "" && !permissionAllowed(permissions, route.Permission) {
				continue
			}
			if !scopeAllows(sel.Kind, route.Scope) {
				continue
			}
			if !authAllowsPrincipal(principal.Method, route.Auth) {
				continue
			}
			allowed = append(allowed, route.ID)
			if route.Surface == httpx.MetaSurfacePage && route.Method == http.MethodGet {
				menu = append(menu, AccessSurfaceMenuItem{
					ID:         route.ID,
					Method:     route.Method,
					Path:       route.Path,
					Module:     route.Module,
					Permission: route.Permission,
					Scope:      string(route.Scope),
				})
			}
		}
		sort.Strings(allowed)
		sort.Slice(menu, func(i, j int) bool { return menu[i].ID < menu[j].ID })

		data := AccessSurfaceData{
			Scope:       string(sel.Kind),
			Allowed:     allowed,
			Permissions: permissions,
			Menu:        menu,
		}
		if sel.TeamID != "" {
			teamID := sel.TeamID
			data.TeamID = &teamID
		}
		if sel.EnvID != "" {
			envID := sel.EnvID
			data.EnvID = &envID
		}
		env, envErr := core.NewSuccessEnvelope(httpx.RequestID(r.Context()), data, core.NowMillis())
		if envErr != nil {
			writeAccessSurfaceError(w, r, core.New(core.CodeInternalError), "error")
			return
		}
		core.WriteEnvelope(w, http.StatusOK, env, nil)
	}
}

func writeAccessSurfaceError(w http.ResponseWriter, r *http.Request, appErr *core.Error, outcome string) {
	if outcome != "" {
		if st := httpx.StateFromContext(r.Context()); st != nil {
			st.SetOutcome(outcome)
		}
	}
	httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
}

func recordAccessSurfaceDenial(r *http.Request, reason string) {
	meta, ok := httpx.RouteMetaFromContext(r.Context())
	if !ok || !meta.HasAuditToken(httpx.AuditTokenDenial) {
		return
	}
	services := httpx.ServicesFromContext(r.Context())
	if services.AuditSink == nil {
		return
	}
	principal, _ := httpx.PrincipalFromContext(r.Context())
	services.AuditSink.Record(r.Context(), httpx.AuditEvent{
		RequestID:   httpx.RequestID(r.Context()),
		RouteID:     meta.ID,
		OperationID: meta.OperationID,
		Outcome:     "denied",
		Reason:      reason,
		Principal:   principal,
	})
}

func checkAccessSurfaceOrigin(r *http.Request) (*core.Error, string) {
	policy := httpx.OriginPolicyFromContext(r.Context())
	if policy.Check(r) == httpx.OriginMismatch {
		return core.New(core.CodeCSRFailed), "origin_mismatch"
	}
	if values := r.Header.Values("Sec-Fetch-Site"); len(values) > 0 {
		if len(values) != 1 {
			return core.New(core.CodeCSRFailed), "fetch_metadata_cross_origin"
		}
		switch strings.ToLower(strings.TrimSpace(values[0])) {
		case "same-origin", "none":
		default:
			return core.New(core.CodeCSRFailed), "fetch_metadata_cross_origin"
		}
	}
	return nil, ""
}

func parseAccessSurfaceScope(r *http.Request) (httpx.ScopeSelection, []core.FieldError, error) {
	sel := httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}
	if r.URL == nil || r.URL.RawQuery == "" {
		return sel, nil, nil
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return httpx.ScopeSelection{}, nil, err
	}
	hasTeam := false
	hasEnv := false
	unknown := make([]string, 0)
	for key := range values {
		switch key {
		case "team_id":
			hasTeam = true
		case "env_id":
			hasEnv = true
		default:
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	fields := make([]core.FieldError, 0, len(unknown)+2)
	for _, key := range unknown {
		fields = append(fields, core.FieldError{
			Field:   key,
			Code:    core.FieldUnknownParameter,
			Message: "unknown query parameter",
		})
	}
	if hasTeam && hasEnv {
		fields = append(fields, core.FieldError{
			Field:   "team_id",
			Code:    core.FieldConflict,
			Message: "team_id and env_id are mutually exclusive",
		})
		return httpx.ScopeSelection{}, fields, nil
	}
	if hasTeam {
		vals := values["team_id"]
		if len(vals) != 1 || !core.ValidateUUIDv7(vals[0]) {
			fields = append(fields, core.FieldError{
				Field:   "team_id",
				Code:    core.FieldInvalidFormat,
				Message: "team_id must be a single UUIDv7",
			})
		} else {
			sel = httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: vals[0]}
		}
	}
	if hasEnv {
		vals := values["env_id"]
		if len(vals) != 1 || !core.ValidateUUIDv7(vals[0]) {
			fields = append(fields, core.FieldError{
				Field:   "env_id",
				Code:    core.FieldInvalidFormat,
				Message: "env_id must be a single UUIDv7",
			})
		} else {
			sel = httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: vals[0]}
		}
	}
	if len(fields) > 0 {
		return httpx.ScopeSelection{}, fields, nil
	}
	return sel, nil, nil
}

func normalizePermissions(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func permissionAllowed(permissions []string, required string) bool {
	for _, p := range permissions {
		if p == "*" || p == required {
			return true
		}
	}
	return false
}

func authAllowsPrincipal(method httpx.AuthMethod, routeAuth httpx.MetaAuth) bool {
	switch routeAuth {
	case httpx.MetaAuthPublic, httpx.MetaAuthNone:
		return true
	case httpx.MetaAuthSession:
		return method == httpx.AuthMethodSession
	case httpx.MetaAuthSessionOrAPIKey:
		return method == httpx.AuthMethodSession || method == httpx.AuthMethodAPIKey
	case httpx.MetaAuthAPIKey:
		return method == httpx.AuthMethodAPIKey
	default:
		return false
	}
}

func scopeAllows(selected httpx.AccessScopeKind, routeScope httpx.MetaScope) bool {
	switch selected {
	case httpx.AccessScopePlatform:
		return routeScope != httpx.MetaScopeTeam
	case httpx.AccessScopeTeam:
		return routeScope != httpx.MetaScopePlatform
	case httpx.AccessScopeEnvironment:
		switch routeScope {
		case httpx.MetaScopeEnvironment, httpx.MetaScopeObject, httpx.MetaScopeSelf, httpx.MetaScopeNone:
			return true
		default:
			return false
		}
	default:
		return false
	}
}
