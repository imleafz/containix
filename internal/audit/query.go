package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

const (
	// OperationListAuditLogs 是 /api/v1/audit 的稳定 operationId（游标绑定）。
	OperationListAuditLogs = "listAuditLogs"
	// DefaultExportMaxRows 是同步导出兼容入口的行数上限。
	DefaultExportMaxRows = 10000
	maxExportBytes       = 10 << 20
	maxMultiFilterValues = 20
)

var errExportTooLarge = errors.New("audit: export byte limit exceeded")

// limitedBuffer 在写入时即时限制字节上限，避免先在内存拼装完整导出结果。
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		return 0, errExportTooLarge
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) Bytes() []byte { return l.buf.Bytes() }

// LogDTO 是审计日志响应/导出的稳定字段集合（与 schema audit_logs 对齐）。
type LogDTO struct {
	ID           string         `json:"id"`
	ChainID      string         `json:"chain_id"`
	ChainSeq     int64          `json:"chain_seq"`
	PrevHash     string         `json:"prev_hash"`
	RowHash      string         `json:"row_hash"`
	OccurredAt   core.Millis    `json:"occurred_at"`
	CreatedAt    core.Millis    `json:"created_at"`
	Action       string         `json:"action"`
	Severity     string         `json:"severity"`
	Outcome      string         `json:"outcome"`
	ActorType    string         `json:"actor_type"`
	ActorID      *string        `json:"actor_id"`
	TeamID       *string        `json:"team_id"`
	EnvID        *string        `json:"env_id"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	Details      map[string]any `json:"details"`
	RequestID    string         `json:"request_id"`
}

// ListData 是 GET /api/v1/audit 的 data 结构（游标分页，无 total）。
type ListData struct {
	Items      []LogDTO              `json:"items"`
	Pagination core.CursorPagination `json:"pagination"`
}

// ActionsData 与 ResourceTypesData 是枚举端点的 data 结构（空集合为 []）。
type ActionsData struct {
	Items []ActionInfo `json:"items"`
}

type ResourceTypesData struct {
	Items []string `json:"items"`
}

// QueryFilter 是经严格白名单校验的查询参数；多值过滤为 OR 语义。
type QueryFilter struct {
	Action       []string
	ResourceType []string
	ResourceID   string
	ActorType    []string
	ActorID      string
	Outcome      []string
	Severity     []string
	RequestID    string
	TeamID       string
	EnvID        string
	OccurredFrom core.Millis
	OccurredTo   core.Millis
	Sort         string // 规范化排序表达式，如 "-occurred_at,id"
	Limit        int
	Cursor       string
}

var queryParamWhitelist = map[string]bool{
	"action": true, "resource_type": true, "resource_id": true,
	"actor_type": true, "actor_id": true, "outcome": true, "severity": true,
	"request_id": true, "team_id": true, "env_id": true,
	"occurred_from": true, "occurred_to": true,
	"sort": true, "limit": true, "cursor": true,
}

var exportParamWhitelist = map[string]bool{
	"action": true, "resource_type": true, "resource_id": true,
	"actor_type": true, "actor_id": true, "outcome": true, "severity": true,
	"request_id": true, "team_id": true, "env_id": true,
	"occurred_from": true, "occurred_to": true,
	"sort": true, "format": true,
}

var sortColumns = map[string]string{
	"occurred_at": "occurred_at",
	"created_at":  "created_at",
	"action":      "action",
	"severity":    "severity",
	"outcome":     "outcome",
	"id":          "id",
}

// ParseQuery 校验 GET /api/v1/audit 查询参数；返回字段错误或 core.ErrInvalidCursor。
func ParseQuery(values url.Values, export bool) (QueryFilter, []core.FieldError, error) {
	allowed := queryParamWhitelist
	if export {
		allowed = exportParamWhitelist
	}
	var fields []core.FieldError
	unknown := make([]string, 0)
	for key := range values {
		if !allowed[key] {
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	for _, key := range unknown {
		fields = append(fields, core.FieldError{Field: key, Code: core.FieldUnknownParameter, Message: "unknown query parameter"})
	}

	single := func(key string) string {
		vals := values[key]
		if len(vals) > 1 {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldInvalidFormat, Message: "must be a single value"})
			return ""
		}
		if len(vals) == 0 {
			return ""
		}
		return vals[0]
	}
	enumList := func(key string, validate func(string) bool) []string {
		raw := single(key)
		if raw == "" {
			return nil
		}
		parts := strings.Split(raw, ",")
		if len(parts) > maxMultiFilterValues {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldTooLong, Message: "too many values"})
			return nil
		}
		seen := make(map[string]bool, len(parts))
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if seen[p] {
				fields = append(fields, core.FieldError{Field: key, Code: core.FieldDuplicate, Message: "duplicate value"})
				continue
			}
			seen[p] = true
			if !validate(p) {
				fields = append(fields, core.FieldError{Field: key, Code: core.FieldUnsupportedValue, Message: "unsupported value"})
				continue
			}
			out = append(out, p)
		}
		sort.Strings(out)
		return out
	}
	uuidValue := func(key string) string {
		raw := single(key)
		if raw == "" {
			return ""
		}
		if !core.ValidateUUIDv7(raw) {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldInvalidFormat, Message: "must be a UUIDv7"})
			return ""
		}
		return raw
	}

	filter := QueryFilter{
		Action:       enumList("action", ValidAction),
		ResourceType: enumList("resource_type", func(s string) bool { return s != "" && ValidResourceType(s) }),
		ResourceID:   uuidValue("resource_id"),
		ActorType:    enumList("actor_type", validActorType),
		ActorID:      uuidValue("actor_id"),
		Outcome:      enumList("outcome", validOutcome),
		Severity:     enumList("severity", validSeverity),
		RequestID:    uuidValue("request_id"),
		TeamID:       uuidValue("team_id"),
		EnvID:        uuidValue("env_id"),
		Sort:         "-occurred_at,id",
		Limit:        core.DefaultLimit,
	}

	parseTime := func(key string) core.Millis {
		raw := single(key)
		if raw == "" {
			return 0
		}
		m, err := core.ParseRFC3339Millis(raw)
		if err != nil {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldInvalidFormat, Message: "must be UTC RFC 3339 milliseconds"})
			return 0
		}
		return m
	}
	filter.OccurredFrom = parseTime("occurred_from")
	filter.OccurredTo = parseTime("occurred_to")
	if filter.OccurredFrom != 0 && filter.OccurredTo != 0 && filter.OccurredFrom > filter.OccurredTo {
		fields = append(fields, core.FieldError{Field: "occurred_to", Code: core.FieldOutOfRange, Message: "must be >= occurred_from"})
	}

	if raw, ok := values["sort"]; ok {
		if len(raw) != 1 {
			fields = append(fields, core.FieldError{Field: "sort", Code: core.FieldInvalidFormat, Message: "must be a single value"})
		} else {
			filter.Sort = parseSort(raw[0], &fields)
		}
	}

	if !export {
		if raw, ok := values["limit"]; ok {
			if len(raw) != 1 {
				fields = append(fields, core.FieldError{Field: "limit", Code: core.FieldInvalidFormat, Message: "must be a single value"})
			} else {
				limit, limitErrs := core.ParseLimit(raw[0])
				fields = append(fields, limitErrs...)
				filter.Limit = limit
			}
		}
		cursor := single("cursor")
		if cursor != "" {
			if err := core.ValidateCursorFormat(cursor); err != nil {
				return filter, nil, core.ErrInvalidCursor
			}
			filter.Cursor = cursor
		}
	}

	return filter, core.NormalizeFieldErrors(fields), nil
}

// ParseExportFormat 校验同步导出 format 参数（csv/json/ndjson，默认 csv）。
func ParseExportFormat(values url.Values) (string, []core.FieldError) {
	vals := values["format"]
	if len(vals) == 0 {
		return "csv", nil
	}
	if len(vals) != 1 {
		return "", []core.FieldError{{Field: "format", Code: core.FieldInvalidFormat, Message: "must be a single value"}}
	}
	switch vals[0] {
	case "csv", "json", "ndjson":
		return vals[0], nil
	default:
		return "", []core.FieldError{{Field: "format", Code: core.FieldUnsupportedValue, Message: "must be csv, json or ndjson"}}
	}
}

func parseSort(raw string, fields *[]core.FieldError) string {
	parts := strings.Split(raw, ",")
	if len(parts) > 3 {
		*fields = append(*fields, core.FieldError{Field: "sort", Code: core.FieldTooLong, Message: "too many sort fields"})
		return "-occurred_at,id"
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(parts)+1)
	for _, p := range parts {
		desc := false
		name := p
		if strings.HasPrefix(name, "-") {
			desc = true
			name = name[1:]
		}
		if _, ok := sortColumns[name]; !ok {
			*fields = append(*fields, core.FieldError{Field: "sort", Code: core.FieldNotAllowed, Message: "sort field not allowed"})
			return "-occurred_at,id"
		}
		// tiebreaker 固定为 id 升序，不接受 -id 作为排序项（避免稳定游标歧义）。
		if name == "id" && desc {
			*fields = append(*fields, core.FieldError{Field: "sort", Code: core.FieldNotAllowed, Message: "descending id is not allowed"})
			return "-occurred_at,id"
		}
		if seen[name] {
			*fields = append(*fields, core.FieldError{Field: "sort", Code: core.FieldDuplicate, Message: "duplicate sort field"})
			return "-occurred_at,id"
		}
		seen[name] = true
		if desc {
			out = append(out, "-"+name)
		} else {
			out = append(out, name)
		}
	}
	if !seen["id"] {
		out = append(out, "id")
	}
	return strings.Join(out, ",")
}

type sortTerm struct {
	col  string
	desc bool
}

// parseSortTerms 将规范化排序表达式展开为有序字段列表（含 id 升序 tiebreaker）。
func parseSortTerms(sort string) []sortTerm {
	parts := strings.Split(sort, ",")
	terms := make([]sortTerm, 0, len(parts))
	for _, p := range parts {
		desc := strings.HasPrefix(p, "-")
		name := strings.TrimPrefix(p, "-")
		col, ok := sortColumns[name]
		if !ok {
			col = "occurred_at"
		}
		terms = append(terms, sortTerm{col: col, desc: desc})
	}
	return terms
}

// encodeSortValues 将复合排序键编码为游标 SortKey（JSON 字符串数组）。
func encodeSortValues(vals []string) (string, error) {
	b, err := json.Marshal(vals)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// decodeSortValues 解析复合排序键；数量必须与排序表达式字段数一致。
func decodeSortValues(raw string, want int) ([]string, error) {
	var vals []string
	if err := json.Unmarshal([]byte(raw), &vals); err != nil || len(vals) != want {
		return nil, core.ErrInvalidCursor
	}
	for _, v := range vals {
		if v == "" {
			return nil, core.ErrInvalidCursor
		}
	}
	return vals, nil
}

func sortValues(item LogDTO, terms []sortTerm) []string {
	vals := make([]string, len(terms))
	for i, term := range terms {
		vals[i] = columnValue(item, term.col)
	}
	return vals
}

func columnValue(item LogDTO, col string) string {
	switch col {
	case "created_at":
		return strconv.FormatInt(int64(item.CreatedAt), 10)
	case "action":
		return item.Action
	case "severity":
		return item.Severity
	case "outcome":
		return item.Outcome
	case "id":
		return item.ID
	default:
		return strconv.FormatInt(int64(item.OccurredAt), 10)
	}
}

// Service 提供 AUD-01 查询、详情、枚举与同步导出能力（页面与 API 共用）。
type Service struct {
	DB             store.DB
	CursorSigner   core.CursorSigner
	Now            func() core.Millis
	ExportMaxRows  int
	ExportMaxBytes int // <=0 时取 10 MiB（安全同步导出兼容入口上限）
}

func (s *Service) now() core.Millis {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return core.NowMillis()
}

// List 按游标分页查询审计日志；游标签名绑定主体、作用域、operationId、规范化过滤/排序与 limit。
func (s *Service) List(ctx context.Context, filter QueryFilter, principal httpx.Principal) (ListData, *core.Error) {
	if s == nil || s.DB == nil || s.CursorSigner == nil {
		return ListData{}, core.New(core.CodeServiceUnavailable)
	}
	digest := s.bindingDigest(filter, principal)
	terms := parseSortTerms(filter.Sort)
	var sortVals []string
	if filter.Cursor != "" {
		p, err := s.CursorSigner.Verify(ctx, filter.Cursor)
		if err != nil || p.Binding != digest {
			return ListData{}, core.New(core.CodeInvalidCursor)
		}
		sortVals, err = decodeSortValues(p.SortKey, len(terms))
		if err != nil || p.LastID == "" {
			return ListData{}, core.New(core.CodeInvalidCursor)
		}
	}
	where, args := buildWhere(filter, sortVals, terms)
	query := `SELECT id, chain_id, chain_seq, prev_hash, row_hash, occurred_at, created_at,
		action, severity, outcome, actor_type, actor_id, team_id, env_id,
		resource_type, resource_id, details, request_id
		FROM audit_logs` + where + ` ORDER BY ` + orderClause(filter.Sort) + ` LIMIT ?`
	args = append(args, filter.Limit+1)

	rows, err := s.DB.Query(ctx, query, args...)
	if err != nil {
		return ListData{}, core.Wrap(core.CodeServiceUnavailable, err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]LogDTO, 0, filter.Limit)
	for rows.Next() {
		item, scanErr := scanLog(rows)
		if scanErr != nil {
			return ListData{}, core.Wrap(core.CodeInternalError, scanErr)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return ListData{}, core.Wrap(core.CodeServiceUnavailable, err)
	}
	hasMore := len(items) > filter.Limit
	if hasMore {
		items = items[:filter.Limit]
	}
	nextCursor := ""
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		sortKey, signErr := encodeSortValues(sortValues(last, terms))
		if signErr != nil {
			return ListData{}, core.Wrap(core.CodeInternalError, signErr)
		}
		ttl := core.DefaultCursorTTL
		if cs, ok := s.CursorSigner.(*CursorSigner); ok && cs.TTL > 0 {
			ttl = cs.TTL
		}
		p := core.CursorPayload{
			LastID:    last.ID,
			SortKey:   sortKey,
			Binding:   digest,
			ExpiresAt: core.MillisFromTime(s.now().Time().Add(ttl)),
		}
		nextCursor, err = s.CursorSigner.Sign(ctx, p)
		if err != nil {
			return ListData{}, core.Wrap(core.CodeInternalError, err)
		}
	}
	return ListData{
		Items:      items,
		Pagination: core.NewCursorPagination(filter.Limit, nextCursor),
	}, nil
}

// Get 返回单条审计日志详情；不存在或 ID 非法统一 404 NOT_FOUND（防枚举）。
func (s *Service) Get(ctx context.Context, id string) (LogDTO, *core.Error) {
	if s == nil || s.DB == nil || !core.ValidateUUIDv7(id) {
		return LogDTO{}, core.New(core.CodeNotFound)
	}
	row := s.DB.QueryRow(ctx,
		`SELECT id, chain_id, chain_seq, prev_hash, row_hash, occurred_at, created_at,
			action, severity, outcome, actor_type, actor_id, team_id, env_id,
			resource_type, resource_id, details, request_id
			FROM audit_logs WHERE id = ?`, id,
	)
	item, err := scanLog(row)
	if errors.Is(err, store.ErrNoRows) || errors.Is(err, sql.ErrNoRows) {
		return LogDTO{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return LogDTO{}, core.Wrap(core.CodeInternalError, err)
	}
	return item, nil
}

// Actions 返回已固化动作枚举。
func (s *Service) Actions() ActionsData { return ActionsData{Items: ActionInfos()} }

// ResourceTypes 返回已固化资源类型枚举。
func (s *Service) ResourceTypes() ResourceTypesData { return ResourceTypesData{Items: ResourceTypes()} }

// ExportResult 是同步导出兼容入口的字节内容与下载元信息。
type ExportResult struct {
	Format      string
	ContentType string
	Filename    string
	Body        []byte
}

// Export 按同一过滤白名单同步导出（csv/json/ndjson），受行数与体积上限约束。
func (s *Service) Export(ctx context.Context, filter QueryFilter, format string) (ExportResult, *core.Error) {
	if s == nil || s.DB == nil {
		return ExportResult{}, core.New(core.CodeServiceUnavailable)
	}
	where, args := buildWhere(filter, nil, parseSortTerms(filter.Sort))
	maxRows := s.ExportMaxRows
	if maxRows <= 0 {
		maxRows = DefaultExportMaxRows
	}
	query := `SELECT id, chain_id, chain_seq, prev_hash, row_hash, occurred_at, created_at,
		action, severity, outcome, actor_type, actor_id, team_id, env_id,
		resource_type, resource_id, details, request_id
		FROM audit_logs` + where + ` ORDER BY ` + orderClause(filter.Sort) + ` LIMIT ?`
	args = append(args, maxRows)

	rows, err := s.DB.Query(ctx, query, args...)
	if err != nil {
		return ExportResult{}, core.Wrap(core.CodeServiceUnavailable, err)
	}
	defer func() { _ = rows.Close() }()

	// 边读边写并即时检查字节上限，避免先在内存拼装完整导出再拒绝导致放大。
	byteLimit := s.ExportMaxBytes
	if byteLimit <= 0 {
		byteLimit = maxExportBytes
	}
	buf := &limitedBuffer{limit: byteLimit}
	var csvWriter *csv.Writer
	var ndjsonEnc *json.Encoder
	switch format {
	case "json":
		_, _ = buf.Write([]byte("["))
	case "ndjson":
		ndjsonEnc = json.NewEncoder(buf)
	default:
		csvWriter = csv.NewWriter(buf)
		_ = csvWriter.Write([]string{
			"id", "chain_id", "chain_seq", "prev_hash", "row_hash",
			"occurred_at", "created_at", "action", "severity", "outcome",
			"actor_type", "actor_id", "team_id", "env_id",
			"resource_type", "resource_id", "details", "request_id",
		})
		csvWriter.Flush()
	}
	tooLarge := func() *core.Error {
		return core.New(core.CodePayloadTooLarge, core.WithData(map[string]int{"max_bytes": byteLimit}))
	}
	count := 0
	for rows.Next() {
		item, scanErr := scanLog(rows)
		if scanErr != nil {
			return ExportResult{}, core.Wrap(core.CodeInternalError, scanErr)
		}
		var writeErr error
		switch format {
		case "json":
			if count > 0 {
				_, writeErr = buf.Write([]byte(","))
			}
			if writeErr == nil {
				var encoded []byte
				encoded, writeErr = json.Marshal(item)
				if writeErr == nil {
					_, writeErr = buf.Write(encoded)
				}
			}
		case "ndjson":
			writeErr = ndjsonEnc.Encode(item)
		default:
			details, _ := json.Marshal(item.Details)
			record := []string{
				item.ID, item.ChainID, strconv.FormatInt(item.ChainSeq, 10),
				item.PrevHash, item.RowHash, item.OccurredAt.String(), item.CreatedAt.String(),
				item.Action, item.Severity, item.Outcome, item.ActorType,
				stringPtr(item.ActorID), stringPtr(item.TeamID), stringPtr(item.EnvID),
				item.ResourceType, item.ResourceID, string(details), item.RequestID,
			}
			for i, cell := range record {
				record[i] = csvSafe(cell)
			}
			writeErr = csvWriter.Write(record)
			if writeErr == nil {
				csvWriter.Flush()
				writeErr = csvWriter.Error()
			}
		}
		if errors.Is(writeErr, errExportTooLarge) {
			return ExportResult{}, tooLarge()
		}
		if writeErr != nil {
			return ExportResult{}, core.Wrap(core.CodeInternalError, writeErr)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return ExportResult{}, core.Wrap(core.CodeServiceUnavailable, err)
	}
	if format == "json" {
		if _, err := buf.Write([]byte("]")); errors.Is(err, errExportTooLarge) {
			return ExportResult{}, tooLarge()
		} else if err != nil {
			return ExportResult{}, core.Wrap(core.CodeInternalError, err)
		}
	}
	body := buf.Bytes()
	contentType := map[string]string{
		"csv":    "text/csv; charset=utf-8",
		"json":   "application/json; charset=utf-8",
		"ndjson": "application/x-ndjson; charset=utf-8",
	}[format]
	return ExportResult{
		Format:      format,
		ContentType: contentType,
		Filename:    fmt.Sprintf("containix-audit-%s.%s", s.now().Time().UTC().Format("20060102T150405Z"), format),
		Body:        body,
	}, nil
}

func csvSafe(cell string) string {
	if cell == "" {
		return ""
	}
	switch cell[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + cell
	default:
		return cell
	}
}

func stringPtr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Service) bindingDigest(filter QueryFilter, principal httpx.Principal) string {
	kind := principal.ActorType
	if kind == "" {
		kind = ActorAnonymous
	}
	id := principal.ActorID
	if !principal.Authenticated() {
		id = ""
	}
	b := core.CursorBinding{
		PrincipalKind: kind,
		PrincipalID:   id,
		Scope:         "platform",
		OperationID:   OperationListAuditLogs,
		FilterDigest:  filterDigest(filter),
		SortDigest:    sha256Hex(filter.Sort),
		Limit:         filter.Limit,
	}
	return b.Digest()
}

func filterDigest(f QueryFilter) string {
	canonical := strings.Join([]string{
		strings.Join(f.Action, ","), strings.Join(f.ResourceType, ","),
		f.ResourceID, strings.Join(f.ActorType, ","), f.ActorID,
		strings.Join(f.Outcome, ","), strings.Join(f.Severity, ","),
		f.RequestID, f.TeamID, f.EnvID,
		strconv.FormatInt(int64(f.OccurredFrom), 10), strconv.FormatInt(int64(f.OccurredTo), 10),
	}, "\x1f")
	return sha256Hex(canonical)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func orderClause(sort string) string {
	terms := parseSortTerms(sort)
	out := make([]string, 0, len(terms))
	for _, term := range terms {
		if term.desc {
			out = append(out, term.col+" DESC")
		} else {
			out = append(out, term.col+" ASC")
		}
	}
	return strings.Join(out, ", ")
}

// typedSortArg 将毫秒列游标值转为整数，避免 PostgreSQL/SQLite 的整数与文本比较差异。
func typedSortArg(col, raw string) any {
	if col == "occurred_at" || col == "created_at" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return n
		}
	}
	return raw
}

// cursorPredicate 构造复合排序的严格字典序 keyset 条件：
// (t1 OP v1) OR (t1=v1 AND t2 OP v2) OR ...；末项恒为 id 升序 tiebreaker。
func cursorPredicate(terms []sortTerm, vals []string) (string, []any) {
	branches := make([]string, 0, len(terms))
	var args []any
	for i, term := range terms {
		var b strings.Builder
		b.WriteByte('(')
		for j := 0; j < i; j++ {
			if j > 0 {
				b.WriteString(" AND ")
			}
			b.WriteString(terms[j].col)
			b.WriteString(" = ?")
			args = append(args, typedSortArg(terms[j].col, vals[j]))
		}
		if i > 0 {
			b.WriteString(" AND ")
		}
		op := ">"
		if term.desc {
			op = "<"
		}
		b.WriteString(term.col)
		b.WriteByte(' ')
		b.WriteString(op)
		b.WriteString(" ?)")
		args = append(args, typedSortArg(term.col, vals[i]))
		branches = append(branches, b.String())
	}
	return "(" + strings.Join(branches, " OR ") + ")", args
}

func buildWhere(f QueryFilter, sortVals []string, terms []sortTerm) (string, []any) {
	var conds []string
	var args []any
	addIn := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		placeholders := make([]string, len(vals))
		for i, v := range vals {
			placeholders[i] = "?"
			args = append(args, v)
		}
		conds = append(conds, col+" IN ("+strings.Join(placeholders, ", ")+")")
	}
	addEq := func(col, val string) {
		if val == "" {
			return
		}
		conds = append(conds, col+" = ?")
		args = append(args, val)
	}
	addIn("action", f.Action)
	addIn("resource_type", f.ResourceType)
	addIn("actor_type", f.ActorType)
	addIn("outcome", f.Outcome)
	addIn("severity", f.Severity)
	addEq("resource_id", f.ResourceID)
	addEq("actor_id", f.ActorID)
	addEq("request_id", f.RequestID)
	addEq("team_id", f.TeamID)
	addEq("env_id", f.EnvID)
	if f.OccurredFrom != 0 {
		conds = append(conds, "occurred_at >= ?")
		args = append(args, int64(f.OccurredFrom))
	}
	if f.OccurredTo != 0 {
		conds = append(conds, "occurred_at <= ?")
		args = append(args, int64(f.OccurredTo))
	}
	if len(sortVals) == len(terms) && len(sortVals) > 0 {
		pred, predArgs := cursorPredicate(terms, sortVals)
		conds = append(conds, pred)
		args = append(args, predArgs...)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

type scanner interface {
	Scan(dest ...any) error
}

func scanLog(row scanner) (LogDTO, error) {
	var item LogDTO
	var actorID, teamID, envID, details sql.NullString
	err := row.Scan(
		&item.ID, &item.ChainID, &item.ChainSeq, &item.PrevHash, &item.RowHash,
		&item.OccurredAt, &item.CreatedAt,
		&item.Action, &item.Severity, &item.Outcome, &item.ActorType,
		&actorID, &teamID, &envID,
		&item.ResourceType, &item.ResourceID, &details, &item.RequestID,
	)
	if err != nil {
		return LogDTO{}, err
	}
	if actorID.Valid && actorID.String != "" {
		v := actorID.String
		item.ActorID = &v
	}
	if teamID.Valid && teamID.String != "" {
		v := teamID.String
		item.TeamID = &v
	}
	if envID.Valid && envID.String != "" {
		v := envID.String
		item.EnvID = &v
	}
	item.Details = map[string]any{}
	if details.Valid && details.String != "" {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(details.String), &parsed); err != nil {
			return LogDTO{}, fmt.Errorf("audit: decode details: %w", err)
		}
		item.Details = SanitizeDetails(parsed)
	}
	return item, nil
}
