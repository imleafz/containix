package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

// AuditService 是 AUD-01 页面与 API 共用的查询/导出服务接口；
// handler 仅做参数绑定、响应外壳与下载头设置，不含 SQL、授权或审计逻辑。
type AuditService interface {
	List(ctx context.Context, filter audit.QueryFilter, principal httpx.Principal) (audit.ListData, *core.Error)
	Get(ctx context.Context, id string) (audit.LogDTO, *core.Error)
	Actions() audit.ActionsData
	ResourceTypes() audit.ResourceTypesData
	Export(ctx context.Context, filter audit.QueryFilter, format string) (audit.ExportResult, *core.Error)
}

func writeEnvelope(w http.ResponseWriter, r *http.Request, data any) {
	env, err := core.NewSuccessEnvelope(httpx.RequestID(r.Context()), data, core.NowMillis())
	if err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	core.WriteEnvelope(w, http.StatusOK, env, nil)
}

func auditListHandler(svc AuditService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := httpx.PrincipalFromContext(r.Context())
		if !ok || !principal.Authenticated() {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		filter, fieldErrs, err := audit.ParseQuery(r.URL.Query(), false)
		if errors.Is(err, core.ErrInvalidCursor) {
			httpx.WriteError(w, r, core.New(core.CodeInvalidCursor), httpx.RequestID(r.Context()))
			return
		}
		if len(fieldErrs) > 0 {
			httpx.WriteError(w, r, core.ValidationError(fieldErrs...), httpx.RequestID(r.Context()))
			return
		}
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		data, appErr := svc.List(r.Context(), filter, principal)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		writeEnvelope(w, r, data)
	}
}

func auditGetHandler(svc AuditService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := httpx.PrincipalFromContext(r.Context()); !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		data, appErr := svc.Get(r.Context(), r.PathValue("id"))
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		writeEnvelope(w, r, data)
	}
}

func auditActionsHandler(svc AuditService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := httpx.PrincipalFromContext(r.Context()); !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		writeEnvelope(w, r, svc.Actions())
	}
}

func auditResourceTypesHandler(svc AuditService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := httpx.PrincipalFromContext(r.Context()); !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		writeEnvelope(w, r, svc.ResourceTypes())
	}
}

func auditExportHandler(svc AuditService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := httpx.PrincipalFromContext(r.Context()); !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		filter, fieldErrs, err := audit.ParseQuery(r.URL.Query(), true)
		if errors.Is(err, core.ErrInvalidCursor) {
			httpx.WriteError(w, r, core.New(core.CodeInvalidCursor), httpx.RequestID(r.Context()))
			return
		}
		format, formatErrs := audit.ParseExportFormat(r.URL.Query())
		fieldErrs = append(fieldErrs, formatErrs...)
		if len(fieldErrs) > 0 {
			httpx.WriteError(w, r, core.ValidationError(fieldErrs...), httpx.RequestID(r.Context()))
			return
		}
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		result, appErr := svc.Export(r.Context(), filter, format)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		w.Header().Set("Content-Type", result.ContentType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+result.Filename+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(result.Body)
	}
}
