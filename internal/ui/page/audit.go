package page

import (
	"context"
	"io"
	"net/url"
	"strconv"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

const (
	// AuditLogsPath 是审计日志列表页规范路径（功能矩阵 AUD-01）。
	AuditLogsPath = "/audit-logs"
	// AuditFilterFormID 是筛选表单与 422 错误块根 id 前缀。
	AuditFilterFormID = "audit-logs-filter"
	// AuditResultsID 是 htmx 定向交换的结果区域根 id。
	AuditResultsID = "audit-logs-results"
	// AuditDetailID 是事件详情面板根 id。
	AuditDetailID = "audit-log-detail"
)

// AuditFilterValues 是筛选表单回显的原始字符串值（仅非秘密查询参数）。
type AuditFilterValues struct {
	Action       string
	ResourceType string
	ResourceID   string
	ActorType    string
	ActorID      string
	Outcome      string
	Severity     string
	RequestID    string
	TeamID       string
	EnvID        string
	OccurredFrom string
	OccurredTo   string
	Sort         string
	Limit        string
	Cursor       string
}

// AuditLogRowView 是列表行的展示数据；由 handler 从共享查询服务 DTO 映射而来。
type AuditLogRowView struct {
	ID              string
	OccurredAt      string // RFC 3339 UTC 毫秒（<time datetime>）
	OccurredDisplay string // 明确 UTC 的展示文本
	Action          string
	Severity        string
	Outcome         string
	ActorType       string
	ActorID         string
	ResourceType    string
	ResourceID      string
	RequestID       string
	DetailHref      string
}

// AuditDetailEntry 是详情面板中已排序、已格式化的脱敏 details 条目。
type AuditDetailEntry struct {
	Key   string
	Value string
}

// AuditLogDetailView 是单条审计事件的展示数据。
type AuditLogDetailView struct {
	ID              string
	ChainID         string
	ChainSeq        int64
	PrevHash        string
	RowHash         string
	OccurredAt      string
	OccurredDisplay string
	CreatedAt       string
	CreatedDisplay  string
	Action          string
	Severity        string
	Outcome         string
	ActorType       string
	ActorID         string
	TeamID          string
	EnvID           string
	ResourceType    string
	ResourceID      string
	RequestID       string
	Details         []AuditDetailEntry
	CloseHref       string
}

// AuditLogsInput 是 handler 构造列表/详情页面 ViewModel 的纯展示输入。
type AuditLogsInput struct {
	Shell         layout.ShellProps
	FilterValues  AuditFilterValues
	FieldErrors   []core.FieldError
	Actions       []string
	ResourceTypes []string
	Items         []AuditLogRowView
	NextCursor    string
	HasMore       bool
	Limit         int
	ResultsError  *primitive.ErrorStateProps
	Detail        *AuditLogDetailView
}

// AuditLogsViewModel 是整页、结果片段与错误态共用的展示模型。
type AuditLogsViewModel struct {
	Shell          layout.ShellProps
	Filter         primitive.FilterBarProps
	Table          primitive.TableProps
	Pagination     primitive.PaginationProps
	ResultsSummary string
	ResultsState   primitive.ViewState
	HasCursor      bool
	HasNextPage    bool
	FirstPageHref  string
	ShowPagination bool
	Detail         *AuditLogDetailView
}

// BuildAuditLogsViewModel 依据输入组装审计日志页面展示模型（纯函数、无 I/O）。
func BuildAuditLogsViewModel(in AuditLogsInput) AuditLogsViewModel {
	locale := normalizeLocale(in.Shell.Locale)
	t := func(key string, vars ...i18n.Vars) string { return i18n.TFor(locale, key, vars...) }

	labels := map[string]string{
		"action":        t("audit.filter.action"),
		"resource_type": t("audit.filter.resource_type"),
		"resource_id":   t("audit.filter.resource_id"),
		"actor_type":    t("audit.filter.actor_type"),
		"actor_id":      t("audit.filter.actor_id"),
		"outcome":       t("audit.filter.outcome"),
		"severity":      t("audit.filter.severity"),
		"request_id":    t("audit.filter.request_id"),
		"team_id":       t("audit.filter.team_id"),
		"env_id":        t("audit.filter.env_id"),
		"occurred_from": t("audit.filter.occurred_from"),
		"occurred_to":   t("audit.filter.occurred_to"),
		"sort":          t("audit.filter.sort"),
		"limit":         t("audit.filter.limit"),
	}
	fieldErrMessages := map[string]string{}
	for _, fe := range in.FieldErrors {
		if _, exists := fieldErrMessages[fe.Field]; exists {
			continue
		}
		msg := t("validation." + string(fe.Code))
		if msg == "validation."+string(fe.Code) {
			msg = t("validation.generic")
		}
		fieldErrMessages[fe.Field] = msg
	}
	var filterErrors *primitive.FormErrorsProps
	if len(in.FieldErrors) > 0 {
		views := primitive.TranslateFieldErrorsFor(locale, in.FieldErrors, labels, AuditFilterFormID)
		for i := range views {
			if labels[views[i].Field] == "" {
				views[i].Anchor = "" // 未知参数没有对应表单控件，避免悬空锚点
			}
		}
		filterErrors = &primitive.FormErrorsProps{
			FormID:    AuditFilterFormID,
			ErrorCode: string(core.CodeValidationError),
			Title:     t("form.errors_title"),
			Fields:    views,
		}
	}

	raw := in.FilterValues
	limitValue := raw.Limit
	if limitValue == "" {
		effectiveLimit := in.Limit
		if effectiveLimit <= 0 {
			effectiveLimit = 50
		}
		limitValue = strconv.Itoa(effectiveLimit)
	}
	sortValue := raw.Sort
	if sortValue == "" {
		sortValue = "-occurred_at"
	}

	allOption := primitive.SelectOption{Value: "", Label: t("audit.filter.all")}
	actionOptions := append([]primitive.SelectOption{allOption}, stringOptions(in.Actions)...)
	actionOptions = selectedStringOptions(actionOptions, raw.Action)
	resourceOptions := append([]primitive.SelectOption{allOption}, stringOptions(in.ResourceTypes)...)
	resourceOptions = selectedStringOptions(resourceOptions, raw.ResourceType)
	outcomeOptions := append([]primitive.SelectOption{allOption},
		enumSelectOptions(t, "audit.outcome.", []string{"success", "failure", "denied", "error"})...)
	outcomeOptions = selectedStringOptions(outcomeOptions, raw.Outcome)
	severityOptions := append([]primitive.SelectOption{allOption},
		enumSelectOptions(t, "audit.severity.", []string{"debug", "info", "warning", "error", "critical"})...)
	severityOptions = selectedStringOptions(severityOptions, raw.Severity)
	actorOptions := append([]primitive.SelectOption{allOption},
		enumSelectOptions(t, "audit.actor_type.", []string{"user", "api_key", "agent", "system", "anonymous"})...)
	actorOptions = selectedStringOptions(actorOptions, raw.ActorType)
	sortOptions := []primitive.SelectOption{
		{Value: "-occurred_at", Label: t("audit.sort.newest")},
		{Value: "occurred_at", Label: t("audit.sort.oldest")},
		{Value: "-created_at", Label: t("audit.sort.created_desc")},
		{Value: "action", Label: t("audit.sort.action_asc")},
		{Value: "-severity", Label: t("audit.sort.severity_desc")},
		{Value: "outcome", Label: t("audit.sort.outcome_asc")},
	}
	sortOptions = selectedStringOptions(sortOptions, sortValue)
	limitOptions := []primitive.SelectOption{
		{Value: "10", Label: "10"}, {Value: "25", Label: "25"}, {Value: "50", Label: "50"},
		{Value: "100", Label: "100"}, {Value: "200", Label: "200"},
	}
	limitOptions = selectedStringOptions(limitOptions, limitValue)

	field := func(name, labelKey, typ, value, width, placeholder, help string, options []primitive.SelectOption) primitive.FilterField {
		errMsg := fieldErrMessages[name]
		return primitive.FilterField{
			Name: name, Label: t(labelKey), Type: typ, Value: value, Options: options,
			Width: width, Placeholder: placeholder, Help: help,
			Error: errMsg, Invalid: errMsg != "",
		}
	}
	filter := primitive.FilterBarProps{
		ID:          AuditFilterFormID,
		Action:      AuditLogsPath,
		Legend:      t("filter.title"),
		SubmitLabel: t("audit.filter.apply"),
		ResetHref:   AuditLogsPath,
		Errors:      filterErrors,
		HXGet:       AuditLogsPath,
		HXTarget:    "#" + AuditResultsID,
		HXSwap:      "outerHTML",
		HXStatus422: "swap:outerHTML target:#" + AuditFilterFormID + "-errors",
		HXIndicator: "#audit-logs-indicator",
		Fields: []primitive.FilterField{
			field("action", "audit.filter.action", "select", raw.Action, "cx-field-md", "", "", actionOptions),
			field("resource_type", "audit.filter.resource_type", "select", raw.ResourceType, "cx-field-md", "", "", resourceOptions),
			field("outcome", "audit.filter.outcome", "select", raw.Outcome, "cx-field-sm", "", "", outcomeOptions),
			field("severity", "audit.filter.severity", "select", raw.Severity, "cx-field-sm", "", "", severityOptions),
			field("actor_type", "audit.filter.actor_type", "select", raw.ActorType, "cx-field-sm", "", "", actorOptions),
			field("actor_id", "audit.filter.actor_id", "text", raw.ActorID, "cx-field-md", t("audit.filter.uuid_placeholder"), "", nil),
			field("resource_id", "audit.filter.resource_id", "text", raw.ResourceID, "cx-field-md", t("audit.filter.uuid_placeholder"), "", nil),
			field("request_id", "audit.filter.request_id", "text", raw.RequestID, "cx-field-md", t("audit.filter.uuid_placeholder"), "", nil),
			field("team_id", "audit.filter.team_id", "text", raw.TeamID, "cx-field-md", t("audit.filter.uuid_placeholder"), "", nil),
			field("env_id", "audit.filter.env_id", "text", raw.EnvID, "cx-field-md", t("audit.filter.uuid_placeholder"), "", nil),
			field("occurred_from", "audit.filter.occurred_from", "text", raw.OccurredFrom, "cx-field-md", t("audit.filter.time_placeholder"), t("audit.filter.time_help"), nil),
			field("occurred_to", "audit.filter.occurred_to", "text", raw.OccurredTo, "cx-field-md", t("audit.filter.time_placeholder"), "", nil),
			field("sort", "audit.filter.sort", "select", sortValue, "cx-field-md", "", "", sortOptions),
			field("limit", "audit.filter.limit", "select", limitValue, "cx-field-sm", "", "", limitOptions),
		},
	}

	columns := []primitive.Column{
		{Key: "occurred_at", Label: t("audit.column.occurred_at")},
		{Key: "action", Label: t("audit.column.action")},
		{Key: "severity", Label: t("audit.column.severity")},
		{Key: "outcome", Label: t("audit.column.outcome")},
		{Key: "actor", Label: t("audit.column.actor")},
		{Key: "resource", Label: t("audit.column.resource")},
		{Key: "request_id", Label: t("audit.column.request_id")},
		{Key: "details", Label: t("audit.column.details")},
	}
	rows := make([]primitive.TableRow, 0, len(in.Items))
	for _, item := range in.Items {
		rows = append(rows, primitive.TableRow{
			ID: "audit-row-" + item.ID,
			Cells: []primitive.TableCell{
				{Text: auditTimeDisplay(item.OccurredAt, item.OccurredDisplay), Datetime: item.OccurredAt},
				{Text: item.Action},
				{Badge: &primitive.BadgeProps{Label: auditEnumLabelFor(locale, "audit.severity.", item.Severity), Tone: auditSeverityTone(item.Severity)}},
				{Badge: &primitive.BadgeProps{Label: auditEnumLabelFor(locale, "audit.outcome.", item.Outcome), Tone: auditOutcomeTone(item.Outcome)}},
				{Text: auditActorDisplay(locale, item.ActorType, item.ActorID)},
				{Text: auditResourceDisplay(locale, item.ResourceType, item.ResourceID)},
				{Text: auditOptionalDisplay(locale, item.RequestID)},
				{Text: t("audit.open_detail"), Href: item.DetailHref},
			},
		})
	}

	state := primitive.StateReady
	var tableError *primitive.ErrorStateProps
	if in.ResultsError != nil {
		state = primitive.StateError
		tableError = in.ResultsError
	} else if len(rows) == 0 {
		state = primitive.StateEmpty
	}
	table := primitive.TableProps{
		ID:            "audit-logs-table",
		Caption:       t("audit.table.caption"),
		CaptionHidden: true,
		Columns:       columns,
		Rows:          rows,
		State:         state,
		Empty: &primitive.EmptyStateProps{
			Title:       t("audit.empty.title"),
			Description: t("audit.empty.description"),
		},
		Error: tableError,
	}

	query := auditListQuery(raw, in.Limit, sortValue)
	hasCursor := raw.Cursor != ""
	hasNext := in.HasMore && in.NextCursor != ""
	firstPageHref := ""
	if hasCursor {
		firstPageHref = primitive.JoinQuery(AuditLogsPath, query)
	}
	summary := ""
	if in.ResultsError == nil {
		countKey := "audit.results.count"
		if len(rows) == 1 {
			countKey = "audit.results.count_one"
		}
		summary = t(countKey, i18n.Vars{"count": strconv.Itoa(len(rows))})
	}

	var detail *AuditLogDetailView
	if in.Detail != nil {
		copied := *in.Detail
		if copied.CloseHref == "" {
			copied.CloseHref = primitive.JoinQuery(AuditLogsPath, query)
		}
		detail = &copied
	}

	return AuditLogsViewModel{
		Shell:  in.Shell,
		Filter: filter,
		Table:  table,
		Pagination: primitive.PaginationProps{
			Mode:       primitive.PaginationCursor,
			BasePath:   AuditLogsPath,
			Query:      query,
			Limit:      max(in.Limit, 1),
			HasMore:    hasNext,
			NextCursor: in.NextCursor,
			Page:       1,
			Pages:      1,
		},
		ResultsSummary: summary,
		ResultsState:   state,
		HasCursor:      hasCursor,
		HasNextPage:    hasNext,
		FirstPageHref:  firstPageHref,
		ShowPagination: hasNext || hasCursor,
		Detail:         detail,
	}
}

func normalizeLocale(locale string) string {
	if norm, ok := i18n.NormalizeLocale(locale); ok {
		return norm
	}
	return i18n.DefaultLocale
}

func stringOptions(values []string) []primitive.SelectOption {
	out := make([]primitive.SelectOption, 0, len(values))
	for _, v := range values {
		out = append(out, primitive.SelectOption{Value: v, Label: v})
	}
	return out
}

func enumSelectOptions(t func(string, ...i18n.Vars) string, prefix string, values []string) []primitive.SelectOption {
	out := make([]primitive.SelectOption, 0, len(values))
	for _, v := range values {
		out = append(out, primitive.SelectOption{Value: v, Label: auditEnumLabel(t, prefix, v)})
	}
	return out
}

func selectedStringOptions(options []primitive.SelectOption, selected string) []primitive.SelectOption {
	found := selected == ""
	for i := range options {
		options[i].Selected = options[i].Value == selected
		if options[i].Selected {
			found = true
		}
	}
	if !found {
		options = append(options, primitive.SelectOption{Value: selected, Label: selected, Selected: true})
	}
	return options
}

func auditListQuery(v AuditFilterValues, limit int, sortValue string) url.Values {
	q := url.Values{}
	for key, value := range map[string]string{
		"action":        v.Action,
		"resource_type": v.ResourceType,
		"resource_id":   v.ResourceID,
		"actor_type":    v.ActorType,
		"actor_id":      v.ActorID,
		"outcome":       v.Outcome,
		"severity":      v.Severity,
		"request_id":    v.RequestID,
		"team_id":       v.TeamID,
		"env_id":        v.EnvID,
		"occurred_from": v.OccurredFrom,
		"occurred_to":   v.OccurredTo,
	} {
		if value != "" {
			q.Set(key, value)
		}
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if sortValue != "" {
		q.Set("sort", sortValue)
	}
	return q
}

func auditEnumLabel(t func(string, ...i18n.Vars) string, prefix, value string) string {
	if value == "" {
		return t("common.none")
	}
	key := prefix + value
	if msg := t(key); msg != key {
		return msg
	}
	return value
}

func auditEnumLabelFor(locale, prefix, value string) string {
	return auditEnumLabel(func(key string, vars ...i18n.Vars) string { return i18n.TFor(locale, key, vars...) }, prefix, value)
}

func auditEnumLabelCtx(ctx context.Context, prefix, value string) string {
	return auditEnumLabelFor(i18n.LocaleFromContext(ctx), prefix, value)
}

func auditOrNoneCtx(ctx context.Context, value string) string {
	if value == "" {
		return i18n.T(ctx, "common.none")
	}
	return value
}

func auditSeverityTone(severity string) primitive.BadgeTone {
	switch severity {
	case "debug", "info":
		return primitive.ToneInfo
	case "warning":
		return primitive.ToneWarning
	case "error", "critical":
		return primitive.ToneDanger
	default:
		return primitive.ToneNeutral
	}
}

func auditOutcomeTone(outcome string) primitive.BadgeTone {
	switch outcome {
	case "success":
		return primitive.ToneSuccess
	case "failure":
		return primitive.ToneWarning
	case "denied", "error":
		return primitive.ToneDanger
	default:
		return primitive.ToneNeutral
	}
}

func auditActorDisplay(locale, actorType, actorID string) string {
	label := auditEnumLabelFor(locale, "audit.actor_type.", actorType)
	if actorID == "" {
		return label
	}
	return label + " · " + actorID
}

func auditResourceDisplay(locale, resourceType, resourceID string) string {
	if resourceType == "" && resourceID == "" {
		return i18n.TFor(locale, "common.none")
	}
	if resourceType == "" {
		return resourceID
	}
	if resourceID == "" {
		return resourceType
	}
	return resourceType + " · " + resourceID
}

func auditOptionalDisplay(locale, value string) string {
	if value == "" {
		return i18n.TFor(locale, "common.none")
	}
	return value
}

func auditTimeDisplay(iso, display string) string {
	if display != "" {
		return display
	}
	return iso
}

// AuditLogsPage 渲染整页（布局 + 导航 + 审计日志内容）。
func AuditLogsPage(vm AuditLogsViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, normalizeLocale(vm.Shell.Locale))
		return layout.AppShell(vm.Shell, auditLogsContent(vm)).Render(ctx, w)
	})
}

// AuditLogsResultsFragment 渲染 htmx 定向交换的列表结果区域（稳定根 id）。
func AuditLogsResultsFragment(vm AuditLogsViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, normalizeLocale(vm.Shell.Locale))
		return auditLogsResults(vm).Render(ctx, w)
	})
}

// AuditLogDetailFragment 渲染单条事件详情面板（稳定根 id）。
func AuditLogDetailFragment(detail AuditLogDetailView, locale string) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, normalizeLocale(locale))
		return auditLogDetailPanel(detail).Render(ctx, w)
	})
}
