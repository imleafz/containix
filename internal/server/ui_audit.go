package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

const (
	// RouteIDAuditLogsPage 是审计日志查询页的路由元数据 id（访问面菜单与测试引用）。
	RouteIDAuditLogsPage = "page.audit_logs"
	// auditLogsTimeLayout 是页面展示用 UTC 时间格式（带明确时区）。
	auditLogsTimeLayout = "2006-01-02 15:04:05.000 UTC"
)

// AuditLogsPageRouteMeta 是 GET /audit-logs 的路由元数据（AUD-01 日志页签）：
// 平台 audit:read、仅会话认证、只读页面不计数、拒绝写审计；不进入公开 OpenAPI。
var AuditLogsPageRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuditLogsPage,
	OperationID: "",
	Method:      http.MethodGet,
	Path:        "/audit-logs",
	Surface:     httpx.MetaSurfacePage,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "audit:read",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitExempt,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

func registerAuditUIPages(reg *httpx.Registry, d uiDeps, svc api.AuditService, log *slog.Logger) error {
	return reg.Register(AuditLogsPageRouteMeta, uiAuditLogsHandler(d, svc, log))
}

// uiAuditLogsHandler 是审计日志查询页/htmx 片段薄 handler：只做查询参数绑定、
// 调用与 JSON API 相同的 internal/audit.Service、映射 ViewModel 与渲染。
func uiAuditLogsHandler(d uiDeps, svc api.AuditService, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		locale := d.locale(r)
		ctx := i18n.WithLocale(r.Context(), locale)
		ctx = i18n.WithDefaultLocale(ctx, d.brand.DefaultLocale)
		r = r.WithContext(ctx)

		principal, ok := httpx.PrincipalFromContext(ctx)
		if !ok || !principal.Authenticated() {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(ctx))
			return
		}

		allValues := r.URL.Query()
		filterValuesRaw, detailID, detailRequested, detailInvalid := splitAuditDetailParam(allValues)
		labels := auditFilterLabels(locale)

		// 查询参数校验与 JSON API 同源同优先级：非法游标先于字段错误返回 400，
		// 未知/非法参数（含详情片段请求）统一返回 422。
		filter, fieldErrs, parseErr := audit.ParseQuery(filterValuesRaw, false)
		filterValues := auditFilterValues(filterValuesRaw)
		actions := auditActionCodes(svc)
		resourceTypes := auditResourceTypes(svc)

		if errors.Is(parseErr, core.ErrInvalidCursor) {
			renderAuditInvalidCursor(ctx, w, r, d, locale, log, filterValuesRaw, filterValues, actions, resourceTypes, filter.Limit)
			return
		}

		if len(fieldErrs) > 0 {
			if htmxresp.IsPartial(r) {
				if err := htmxresp.WriteValidation(ctx, w, r, page.AuditFilterFormID, fieldErrs, labels); err != nil {
					log.Error("render audit logs validation failed", "event", "page.audit_logs.render_failed", "error_class", "render_failed")
					httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
				}
				return
			}
			vm := page.BuildAuditLogsViewModel(page.AuditLogsInput{
				Shell:         d.shellForAudit(w, r, locale),
				FilterValues:  filterValues,
				FieldErrors:   fieldErrs,
				Actions:       actions,
				ResourceTypes: resourceTypes,
				Limit:         filter.Limit,
				ResultsError: &primitive.ErrorStateProps{
					ID:          "audit-logs-error",
					Title:       i18n.TFor(locale, "audit.error.fix_filters_title"),
					Description: i18n.TFor(locale, "audit.error.fix_filters_description"),
					Action:      &primitive.ButtonProps{Label: i18n.TFor(locale, "common.reset"), Href: page.AuditLogsPath},
				},
			})
			renderAuditComponent(ctx, w, r, http.StatusUnprocessableEntity, log, page.AuditLogsPage(vm))
			return
		}

		// 详情片段（htmx 定向加载）：查询参数与游标签名/过期/绑定校验全部通过后才读取详情；
		// 未知/非法 id 统一 404 不泄露。带 cursor 时复用与列表/整页相同的 Service.List 校验路径。
		if htmxresp.IsPartial(r) && detailRequested {
			if filter.Cursor != "" {
				if _, listErr := auditListLogs(ctx, svc, filter, principal); listErr != nil {
					renderAuditListError(ctx, w, r, d, locale, log, filterValuesRaw, filterValues, actions, resourceTypes, filter.Limit, listErr)
					return
				}
			}
			if detailInvalid {
				httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(ctx))
				return
			}
			item, appErr := auditGetLog(ctx, svc, detailID)
			if appErr != nil {
				httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
				return
			}
			detail := auditDetailView(item, auditListURL(filterValuesRaw))
			renderAuditComponent(ctx, w, r, http.StatusOK, log, page.AuditLogDetailFragment(detail, locale))
			return
		}

		if detailRequested && detailInvalid {
			httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(ctx))
			return
		}

		data, listErr := auditListLogs(ctx, svc, filter, principal)
		if listErr != nil {
			renderAuditListError(ctx, w, r, d, locale, log, filterValuesRaw, filterValues, actions, resourceTypes, filter.Limit, listErr)
			return
		}

		var detail *page.AuditLogDetailView
		if detailRequested {
			item, appErr := auditGetLog(ctx, svc, detailID)
			if appErr != nil {
				httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
				return
			}
			dv := auditDetailView(item, auditListURL(filterValuesRaw))
			detail = &dv
		}

		rows := make([]page.AuditLogRowView, 0, len(data.Items))
		for _, item := range data.Items {
			rows = append(rows, auditRowView(item, auditDetailHref(filterValuesRaw, item.ID)))
		}
		nextCursor := ""
		if data.Pagination.NextCursor != nil {
			nextCursor = *data.Pagination.NextCursor
		}
		vm := page.BuildAuditLogsViewModel(page.AuditLogsInput{
			Shell:         d.shellForAudit(w, r, locale),
			FilterValues:  filterValues,
			Actions:       actions,
			ResourceTypes: resourceTypes,
			Items:         rows,
			NextCursor:    nextCursor,
			HasMore:       data.Pagination.HasMore,
			Limit:         filter.Limit,
			Detail:        detail,
		})
		if htmxresp.IsPartial(r) {
			// 多区域更新：替换结果列表，并清空上一次 422 留下的筛选错误块（<hx-partial> 纯片段
			// 跳过主交换，避免旧错误/aria-invalid 残留）。
			err := htmxresp.WritePartials(ctx, w, http.StatusOK, nil, []htmxresp.Partial{
				{Target: "#" + page.AuditResultsID, Swap: "outerHTML", Content: page.AuditLogsResultsFragment(vm)},
				{Target: "#" + page.AuditFilterFormID + "-errors", Swap: "outerHTML", Content: page.AuditFilterErrorsEmpty()},
			})
			if err != nil {
				log.Error("render audit logs partial failed", "event", "page.audit_logs.render_failed", "error_class", "render_failed")
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
			}
			return
		}
		renderAuditComponent(ctx, w, r, http.StatusOK, log, page.AuditLogsPage(vm))
	}
}

func auditListLogs(ctx context.Context, svc api.AuditService, filter audit.QueryFilter, principal httpx.Principal) (audit.ListData, *core.Error) {
	if svc == nil {
		return audit.ListData{}, core.New(core.CodeServiceUnavailable)
	}
	return svc.List(ctx, filter, principal)
}

func renderAuditListError(ctx context.Context, w http.ResponseWriter, r *http.Request, d uiDeps, locale string, log *slog.Logger, filterValuesRaw url.Values, filterValues page.AuditFilterValues, actions, resourceTypes []string, limit int, listErr *core.Error) {
	if listErr == nil {
		listErr = core.New(core.CodeInternalError)
	}
	if listErr.Code == core.CodeInvalidCursor {
		// 签名篡改/过期/绑定不匹配等由服务层返回 INVALID_CURSOR：与 API 一致映射为 400，
		// 修正/重试链接去掉坏游标。
		renderAuditInvalidCursor(ctx, w, r, d, locale, log, filterValuesRaw, filterValues, actions, resourceTypes, limit)
		return
	}
	log.Error("audit logs query failed", "event", "page.audit_logs.query_failed", "error_code", string(listErr.Code))
	status := listErr.StatusCode()
	vm := page.BuildAuditLogsViewModel(page.AuditLogsInput{
		Shell:         d.shellForAudit(w, r, locale),
		FilterValues:  filterValues,
		Actions:       actions,
		ResourceTypes: resourceTypes,
		Limit:         limit,
		ResultsError: &primitive.ErrorStateProps{
			ID:          "audit-logs-error",
			Title:       i18n.TFor(locale, "audit.error.load_title"),
			Description: i18n.TFor(locale, "audit.error.load_description"),
			Action:      &primitive.ButtonProps{Label: i18n.TFor(locale, "common.retry"), Href: auditListURL(filterValuesRaw)},
		},
	})
	if htmxresp.IsPartial(r) {
		renderAuditComponent(ctx, w, r, status, log, page.AuditLogsResultsFragment(vm))
		return
	}
	renderAuditComponent(ctx, w, r, status, log, page.AuditLogsPage(vm))
}

func renderAuditInvalidCursor(ctx context.Context, w http.ResponseWriter, r *http.Request, d uiDeps, locale string, log *slog.Logger, filterValuesRaw url.Values, filterValues page.AuditFilterValues, actions, resourceTypes []string, limit int) {
	resetHref := auditListURLWithout(filterValuesRaw, "cursor")
	shell := d.shellForAudit(w, r, locale)
	// 错误页的主题/语言表单 return_to 也去掉坏游标，避免修正后再次回到 400。
	shell.CurrentPath = resetHref
	vm := page.BuildAuditLogsViewModel(page.AuditLogsInput{
		Shell:         shell,
		FilterValues:  filterValues,
		Actions:       actions,
		ResourceTypes: resourceTypes,
		Limit:         limit,
		ResultsError: &primitive.ErrorStateProps{
			ID:          "audit-logs-error",
			Title:       i18n.TFor(locale, "audit.error.invalid_cursor_title"),
			Description: i18n.TFor(locale, "audit.error.invalid_cursor_description"),
			Action:      &primitive.ButtonProps{Label: i18n.TFor(locale, "common.reset"), Href: resetHref},
		},
	})
	if htmxresp.IsPartial(r) {
		renderAuditComponent(ctx, w, r, http.StatusBadRequest, log, page.AuditLogsResultsFragment(vm))
		return
	}
	renderAuditComponent(ctx, w, r, http.StatusBadRequest, log, page.AuditLogsPage(vm))
}

func renderAuditComponent(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, log *slog.Logger, comp templ.Component) {
	if err := htmxresp.Render(ctx, w, status, comp); err != nil {
		log.Error("render audit logs failed", "event", "page.audit_logs.render_failed", "error_class", "render_failed")
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
	}
}

func (d uiDeps) shellForAudit(w http.ResponseWriter, r *http.Request, locale string) layout.ShellProps {
	return d.shellProps(w, r, locale, i18n.TFor(locale, "audit.title"), []layout.BreadcrumbItem{
		{Label: i18n.TFor(locale, "nav.home"), Href: "/"},
		{Label: i18n.TFor(locale, "audit.breadcrumb")},
	})
}

func splitAuditDetailParam(values url.Values) (rest url.Values, detailID string, requested, invalid bool) {
	rest = make(url.Values, len(values))
	for k, v := range values {
		rest[k] = append([]string(nil), v...)
	}
	vals, ok := rest["event"]
	if !ok {
		return rest, "", false, false
	}
	delete(rest, "event")
	if len(vals) != 1 || strings.TrimSpace(vals[0]) == "" {
		return rest, "", true, true
	}
	return rest, strings.TrimSpace(vals[0]), true, false
}

func auditGetLog(ctx context.Context, svc api.AuditService, id string) (audit.LogDTO, *core.Error) {
	if svc == nil {
		return audit.LogDTO{}, core.New(core.CodeServiceUnavailable)
	}
	return svc.Get(ctx, id)
}

func auditActionCodes(svc api.AuditService) []string {
	if svc == nil {
		return nil
	}
	infos := svc.Actions().Items
	out := make([]string, 0, len(infos))
	for _, item := range infos {
		if item.Action != "" {
			out = append(out, item.Action)
		}
	}
	return out
}

func auditResourceTypes(svc api.AuditService) []string {
	if svc == nil {
		return nil
	}
	types := svc.ResourceTypes().Items
	out := make([]string, 0, len(types))
	for _, item := range types {
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func auditFilterLabels(locale string) map[string]string {
	return map[string]string{
		"action":        i18n.TFor(locale, "audit.filter.action"),
		"resource_type": i18n.TFor(locale, "audit.filter.resource_type"),
		"resource_id":   i18n.TFor(locale, "audit.filter.resource_id"),
		"actor_type":    i18n.TFor(locale, "audit.filter.actor_type"),
		"actor_id":      i18n.TFor(locale, "audit.filter.actor_id"),
		"outcome":       i18n.TFor(locale, "audit.filter.outcome"),
		"severity":      i18n.TFor(locale, "audit.filter.severity"),
		"request_id":    i18n.TFor(locale, "audit.filter.request_id"),
		"team_id":       i18n.TFor(locale, "audit.filter.team_id"),
		"env_id":        i18n.TFor(locale, "audit.filter.env_id"),
		"occurred_from": i18n.TFor(locale, "audit.filter.occurred_from"),
		"occurred_to":   i18n.TFor(locale, "audit.filter.occurred_to"),
		"sort":          i18n.TFor(locale, "audit.filter.sort"),
		"limit":         i18n.TFor(locale, "audit.filter.limit"),
	}
}

func auditFilterValues(values url.Values) page.AuditFilterValues {
	first := func(key string) string {
		if vals, ok := values[key]; ok && len(vals) > 0 {
			return vals[0]
		}
		return ""
	}
	return page.AuditFilterValues{
		Action:       first("action"),
		ResourceType: first("resource_type"),
		ResourceID:   first("resource_id"),
		ActorType:    first("actor_type"),
		ActorID:      first("actor_id"),
		Outcome:      first("outcome"),
		Severity:     first("severity"),
		RequestID:    first("request_id"),
		TeamID:       first("team_id"),
		EnvID:        first("env_id"),
		OccurredFrom: first("occurred_from"),
		OccurredTo:   first("occurred_to"),
		Sort:         first("sort"),
		Limit:        first("limit"),
		Cursor:       first("cursor"),
	}
}

func auditListURL(values url.Values) string {
	if len(values) == 0 {
		return page.AuditLogsPath
	}
	return page.AuditLogsPath + "?" + values.Encode()
}

func auditListURLWithout(values url.Values, drop string) string {
	clone := make(url.Values, len(values))
	for k, v := range values {
		if k == drop {
			continue
		}
		clone[k] = append([]string(nil), v...)
	}
	return auditListURL(clone)
}

func auditDetailHref(values url.Values, id string) string {
	clone := make(url.Values, len(values)+1)
	for k, v := range values {
		clone[k] = append([]string(nil), v...)
	}
	clone.Set("event", id)
	return auditListURL(clone)
}

func auditRowView(item audit.LogDTO, detailHref string) page.AuditLogRowView {
	return page.AuditLogRowView{
		ID:              item.ID,
		OccurredAt:      item.OccurredAt.String(),
		OccurredDisplay: auditDisplayTime(item.OccurredAt),
		Action:          item.Action,
		Severity:        item.Severity,
		Outcome:         item.Outcome,
		ActorType:       item.ActorType,
		ActorID:         stringValue(item.ActorID),
		ResourceType:    item.ResourceType,
		ResourceID:      item.ResourceID,
		RequestID:       item.RequestID,
		DetailHref:      detailHref,
	}
}

func auditDetailView(item audit.LogDTO, closeHref string) page.AuditLogDetailView {
	return page.AuditLogDetailView{
		ID:              item.ID,
		ChainID:         item.ChainID,
		ChainSeq:        item.ChainSeq,
		PrevHash:        item.PrevHash,
		RowHash:         item.RowHash,
		OccurredAt:      item.OccurredAt.String(),
		OccurredDisplay: auditDisplayTime(item.OccurredAt),
		CreatedAt:       item.CreatedAt.String(),
		CreatedDisplay:  auditDisplayTime(item.CreatedAt),
		Action:          item.Action,
		Severity:        item.Severity,
		Outcome:         item.Outcome,
		ActorType:       item.ActorType,
		ActorID:         stringValue(item.ActorID),
		TeamID:          stringValue(item.TeamID),
		EnvID:           stringValue(item.EnvID),
		ResourceType:    item.ResourceType,
		ResourceID:      item.ResourceID,
		RequestID:       item.RequestID,
		Details:         auditDetailEntries(item.Details),
		CloseHref:       closeHref,
	}
}

func auditDisplayTime(m core.Millis) string {
	if m.IsZero() {
		return ""
	}
	return m.Time().UTC().Format(auditLogsTimeLayout)
}

func stringValue(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

// auditDetailEntries 对详情再做一次服务层同源脱敏并按键排序，确保即使注入的自定义
// 查询服务返回未清洗 details，页面也不会输出敏感字段或令牌；templ 负责 HTML 转义。
func auditDetailEntries(details map[string]any) []page.AuditDetailEntry {
	if len(details) == 0 {
		return nil
	}
	safe := audit.SanitizeDetails(details)
	keys := make([]string, 0, len(safe))
	for key := range safe {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]page.AuditDetailEntry, 0, len(keys))
	for _, key := range keys {
		out = append(out, page.AuditDetailEntry{Key: key, Value: auditDetailValue(safe[key])})
	}
	return out
}

func auditDetailValue(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case string:
		return audit.SanitizeString(v)
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			return audit.Redacted
		}
		return audit.SanitizeString(string(encoded))
	}
}
