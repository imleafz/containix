package api

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/accesssurface"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

// AccessSurfaceData / AccessSurfaceMenuItem 保留 API 包导出别名；实现位于可复用 service
// internal/accesssurface（Web 与 API 共用同一过滤与作用域校验逻辑）。
type AccessSurfaceData = accesssurface.Data
type AccessSurfaceMenuItem = accesssurface.MenuItem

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
		service := accesssurface.Service{Registry: reg, Modules: services.ModuleGate}
		data, resolveErr := service.Resolve(r.Context(), principal, sel, decision)
		if resolveErr != nil {
			if resolveErr.Code == core.CodeForbidden {
				recordAccessSurfaceDenial(r, "scope_forbidden")
				writeAccessSurfaceError(w, r, resolveErr, "denied")
				return
			}
			writeAccessSurfaceError(w, r, resolveErr, "")
			return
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
