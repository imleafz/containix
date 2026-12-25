// 命令 tools/schemacheck 校验 SQLite 与 PostgreSQL 初始 DDL 的形状一致性与必需契约。
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Schema 是一份 DDL 的归一化形状。
type Schema struct {
	Tables     map[string]*Table
	TableOrder []string
	Indexes    map[string]*Index
	IndexOrder []string
	Pragmas    []string
}

// Table 是归一化后的表定义。
type Table struct {
	Name        string
	Columns     map[string]*Column
	ColumnOrder []string
	PrimaryKey  []string
	Uniques     []string
	ForeignKeys []ForeignKey
	Checks      []string
}

// ForeignKey 是归一化后的外键定义。
type ForeignKey struct {
	Columns    []string
	RefTable   string
	RefColumns []string
	OnDelete   string
	OnUpdate   string
}

func (fk ForeignKey) key() string {
	return fmt.Sprintf("%s->%s(%s) on delete %s on update %s",
		strings.Join(fk.Columns, ","), fk.RefTable, strings.Join(fk.RefColumns, ","), fk.OnDelete, fk.OnUpdate)
}

// Column 是归一化后的列定义。
type Column struct {
	Name       string
	RawType    string
	TypeFamily string
	NotNull    bool
	HasDefault bool
	Default    string
	Auto       bool
	AutoStyle  string
	Checks     []string
}

// Index 是归一化后的索引定义。
type Index struct {
	Name    string
	Table   string
	Unique  bool
	Columns []string
	Where   string
}

var (
	createTablePattern = regexp.MustCompile(`(?is)^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*)\)$`)
	createIndexPattern = regexp.MustCompile(`(?is)^CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s+ON\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*(?:WHERE\s+(.*))?$`)
	simpleNamePattern  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// requiredColumns 是下游 issue 依赖的最小契约集合。
var requiredColumns = map[string][]string{
	"schema_meta":                   {"id", "schema_name", "applied_at"},
	"users":                         {"id", "email", "password_hash", "session_generation", "is_active", "avatar_key", "created_at", "updated_at"},
	"user_sessions":                 {"id", "user_id", "token_hash", "generation", "revoked_at", "revoked_reason"},
	"user_totp":                     {"user_id", "secret_encrypted", "enabled"},
	"auth_challenges":               {"id", "user_id", "purpose", "token_hash", "expires_at", "consumed_at"},
	"api_keys":                      {"id", "scope", "owner_user_id", "team_id", "token_prefix", "token_hash", "permissions", "revoked_at"},
	"teams":                         {"id", "name", "created_at", "updated_at"},
	"team_members":                  {"team_id", "user_id", "role", "source", "identity_provider_id"},
	"roles":                         {"id", "team_id", "template_key", "name", "is_builtin"},
	"role_permissions":              {"role_id", "permission"},
	"user_roles":                    {"user_id", "role_id"},
	"environments":                  {"id", "name", "kind", "mode", "endpoint", "kubeconfig_encrypted"},
	"environment_security_policies": {"env_id", "allow_privileged", "allow_host_mounts", "allow_host_network", "allow_host_pid", "allow_devices", "allow_volume_delete", "allow_node_file_write"},
	"environment_tags":              {"env_id", "tag"},
	"environment_grants":            {"id", "env_id", "subject_type", "subject_id", "permission"},
	"environment_grant_exceptions":  {"id", "env_id", "subject_type", "subject_id", "permission", "reason", "expires_at"},
	"environment_enrollment":        {"env_id", "secret_encrypted", "secret_version", "rotated_at"},
	"environment_file_roots":        {"env_id", "root_path"},
	"nodes":                         {"id", "env_id", "name", "kind", "status", "agent_version", "protocol_version", "capabilities", "upgrade_supported"},
	"node_tags":                     {"node_id", "tag"},
	"node_credentials":              {"id", "node_id", "env_id", "token_hash", "version", "revoked_at"},
	"agent_registrations":           {"id", "node_id", "env_id", "credential_id", "agent_version", "protocol_version", "capabilities"},
	"agent_ownership":               {"node_id", "owner_id", "lease_id", "acquired_at", "renewed_at", "lease_expires_at"},
	"agent_upgrade_batches":         {"id", "env_id", "selector", "state", "paused"},
	"agent_upgrade_nodes":           {"batch_id", "node_id", "state", "from_version", "to_version"},
	"object_ownership":              {"env_id", "object_kind", "object_id", "owner_type", "owner_id", "claimed_at"},
	"object_shares":                 {"id", "env_id", "object_kind", "object_id", "grantee_type", "grantee_id", "permission"},
	"user_preferences":              {"user_id", "active_environment_id"},
	"replicas":                      {"id", "role", "internal_url", "state", "started_at", "heartbeat_at"},
	"leader_leases":                 {"name", "holder_id", "term", "acquired_at", "renewed_at", "expires_at"},
	"event_outbox":                  {"seq", "id", "topic", "event_type", "env_id", "payload", "created_at", "expires_at"},
	"event_outbox_state":            {"id", "pruned_through_seq", "updated_at"},
	"tasks":                         {"id", "task_type", "env_id", "state", "priority", "attempts", "max_attempts", "available_at", "lease_owner", "lease_id", "lease_expires_at", "idempotency_key", "cancel_requested", "finished_at"},
	"stacks":                        {"id", "env_id", "team_id", "name", "project_name", "deployment_mode", "compose_content", "status", "git_url", "git_branch", "git_auth"},
	"stack_resources":               {"id", "stack_id", "resource_kind", "resource_name", "external_id", "state"},
	"deployment_sagas":              {"id", "stack_id", "env_id", "task_id", "operation", "status", "current_step", "total_steps", "state"},
	"deployment_saga_steps":         {"id", "saga_id", "step_no", "direction", "step_name", "status", "attempts", "input", "output"},
	"port_claims":                   {"id", "env_id", "stack_id", "host_ip", "protocol", "port", "service_name"},
	"scan_policies":                 {"env_id", "enabled", "block_severity", "block_only_fixable", "block_on_missing"},
	"scan_results":                  {"id", "env_id", "task_id", "image_ref", "image_id", "image_digest", "status", "summary", "db_updated_at"},
	"scan_findings":                 {"id", "scan_id", "vulnerability_id", "package_name", "installed_version", "fixed_version", "severity", "fixable"},
	"helm_repos":                    {"id", "env_id", "name", "url", "secret_encrypted"},
	"team_quotas":                   {"team_id", "managed_targets", "replicas", "cpu_millis", "memory_bytes"},
	"team_quota_usage":              {"team_id", "managed_targets", "replicas", "cpu_millis", "memory_bytes", "computed_at"},
	"quota_reservations":            {"id", "team_id", "env_id", "source_kind", "source_id", "idempotency_key", "state", "managed_targets", "replicas", "cpu_millis", "memory_bytes", "expires_at"},
	"notification_channels":         {"id", "name", "kind", "config", "secret_encrypted", "enabled", "allow_private_target"},
	"notification_deliveries":       {"id", "channel_id", "source_event", "source_id", "dedupe_key", "payload", "status", "attempts", "next_attempt_at", "lease_owner", "lease_id", "lease_expires_at"},
	"notification_suppressions":     {"channel_id", "recipient", "reason"},
	"identity_providers":            {"id", "kind", "name", "enabled", "config", "secret_encrypted", "jit_provisioning", "default_team_id"},
	"identity_provider_bindings":    {"id", "provider_id", "user_id", "external_subject", "external_id", "external_username", "external_email", "source"},
	"identity_groups":               {"id", "provider_id", "external_id", "name"},
	"identity_group_team_mappings":  {"group_id", "team_id"},
	"identity_group_members":        {"group_id", "member_external_id"},
	"scim_tokens":                   {"id", "provider_id", "token_hash", "revoked_at"},
	"oidc_auth_states":              {"id", "provider_id", "state_hash", "nonce", "code_verifier_encrypted", "redirect_uri", "expires_at", "consumed_at"},
	"saml_auth_requests":            {"id", "provider_id", "relay_state_hash", "request_id", "expires_at", "consumed_at"},
	"saml_assertion_replays":        {"id", "provider_id", "assertion_id", "not_on_or_after"},
	"sso_exchange_codes":            {"id", "provider_id", "user_id", "code_hash", "expires_at", "consumed_at"},
	"identity_sync_runs":            {"id", "provider_id", "mode", "status", "stats", "started_at", "finished_at"},
	"audit_chains":                  {"chain_id", "replica_id", "last_seq", "pruned_through_seq"},
	"audit_logs":                    {"id", "chain_id", "chain_seq", "prev_hash", "row_hash", "occurred_at", "action", "severity", "outcome", "actor_type", "actor_id", "team_id", "env_id", "details"},
	"audit_anchors":                 {"id", "chain_id", "kind", "from_seq", "to_seq", "head_hash", "key_id", "mac", "prev_mac"},
	"audit_retention_rules":         {"id", "name", "team_id", "action_prefix", "severity", "priority", "retention_days", "enabled"},
	"audit_exports":                 {"id", "requested_by", "format", "filter", "status", "task_id", "artifact_key", "manifest", "expires_at"},
	"audit_forwarders":              {"id", "name", "kind", "config", "secret_encrypted", "enabled"},
	"audit_forwarder_deliveries":    {"id", "forwarder_id", "audit_log_id", "dedupe_key", "payload", "status", "attempts", "next_attempt_at", "lease_owner", "lease_id", "lease_expires_at"},
	"system_settings":               {"id", "version", "document", "updated_by", "updated_at"},
}

func main() {
	sqlitePath := flag.String("sqlite", "schema/sqlite.sql", "SQLite DDL path")
	pgPath := flag.String("pg", "schema/pg.sql", "PostgreSQL DDL path")
	flag.Parse()

	sqliteSchema, problems, err := inspectFiles(*sqlitePath, *pgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "schema-check:", err)
		os.Exit(1)
	}
	if len(problems) > 0 {
		for _, problem := range problems {
			fmt.Fprintln(os.Stderr, "schema-check:", problem)
		}
		os.Exit(1)
	}
	fmt.Printf("schema-check: %d 张表、%d 个索引，SQLite 与 PostgreSQL 形状一致并通过必需契约校验\n", len(sqliteSchema.Tables), len(sqliteSchema.Indexes))
}

func checkFiles(sqlitePath, pgPath string) ([]string, error) {
	_, problems, err := inspectFiles(sqlitePath, pgPath)
	return problems, err
}

func inspectFiles(sqlitePath, pgPath string) (*Schema, []string, error) {
	sqliteSchema, err := parseFile(sqlitePath)
	if err != nil {
		return nil, nil, fmt.Errorf("解析 SQLite DDL: %w", err)
	}
	pgSchema, err := parseFile(pgPath)
	if err != nil {
		return nil, nil, fmt.Errorf("解析 PostgreSQL DDL: %w", err)
	}

	problems := compareSchemas(sqliteSchema, pgSchema)
	problems = append(problems, validateSchema(sqliteSchema, "sqlite")...)
	problems = append(problems, validateSchema(pgSchema, "postgres")...)
	return sqliteSchema, problems, nil
}

func parseFile(path string) (*Schema, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseSQL(string(data))
}

func parseSQL(sql string) (*Schema, error) {
	schema := &Schema{
		Tables:  map[string]*Table{},
		Indexes: map[string]*Index{},
	}
	statements, err := splitStatements(sql)
	if err != nil {
		return nil, err
	}
	for _, statement := range statements {
		normalized := normalizeSpace(statement)
		upper := strings.ToUpper(normalized)
		switch {
		case upper == "":
			continue
		case strings.HasPrefix(upper, "PRAGMA "):
			schema.Pragmas = append(schema.Pragmas, normalized)
		case strings.HasPrefix(upper, "CREATE TABLE "):
			table, err := parseCreateTable(statement)
			if err != nil {
				return nil, err
			}
			if _, exists := schema.Tables[table.Name]; exists {
				return nil, fmt.Errorf("重复表 %s", table.Name)
			}
			schema.Tables[table.Name] = table
			schema.TableOrder = append(schema.TableOrder, table.Name)
		case strings.HasPrefix(upper, "CREATE INDEX ") || strings.HasPrefix(upper, "CREATE UNIQUE INDEX "):
			index, err := parseCreateIndex(statement)
			if err != nil {
				return nil, err
			}
			if _, exists := schema.Indexes[index.Name]; exists {
				return nil, fmt.Errorf("重复索引 %s", index.Name)
			}
			schema.Indexes[index.Name] = index
			schema.IndexOrder = append(schema.IndexOrder, index.Name)
		default:
			return nil, fmt.Errorf("不允许的语句（仅支持单初始 schema 的 CREATE TABLE/INDEX 与 PRAGMA）: %s", truncate(normalized, 120))
		}
	}
	return schema, nil
}

func splitStatements(sql string) ([]string, error) {
	var statements []string
	var current strings.Builder
	inQuote := false
	inComment := false
	for i := 0; i < len(sql); i++ {
		ch := sql[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				current.WriteByte(ch)
			}
			continue
		}
		if inQuote {
			current.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(sql) && sql[i+1] == '\'' {
					i++
					current.WriteByte(sql[i])
					continue
				}
				inQuote = false
			}
			continue
		}
		if ch == '-' && i+1 < len(sql) && sql[i+1] == '-' {
			inComment = true
			i++
			continue
		}
		if ch == '\'' {
			inQuote = true
			current.WriteByte(ch)
			continue
		}
		if ch == ';' {
			text := strings.TrimSpace(current.String())
			if text != "" {
				statements = append(statements, text)
			}
			current.Reset()
			continue
		}
		current.WriteByte(ch)
	}
	if inQuote {
		return nil, errors.New("字符串字面量未闭合")
	}
	if text := strings.TrimSpace(current.String()); text != "" {
		return nil, fmt.Errorf("语句缺少分号结尾: %s", truncate(normalizeSpace(text), 100))
	}
	return statements, nil
}

func parseCreateTable(statement string) (*Table, error) {
	match := createTablePattern.FindStringSubmatch(strings.TrimSpace(statement))
	if match == nil {
		return nil, fmt.Errorf("无法解析建表语句: %s", truncate(normalizeSpace(statement), 120))
	}
	table := &Table{
		Name:    match[1],
		Columns: map[string]*Column{},
	}
	items, err := splitTopLevel(match[2], ',')
	if err != nil {
		return nil, fmt.Errorf("表 %s: %w", table.Name, err)
	}
	for _, rawItem := range items {
		item := strings.TrimSpace(rawItem)
		if item == "" {
			continue
		}
		if err := parseTableItem(table, item); err != nil {
			return nil, fmt.Errorf("表 %s: %w", table.Name, err)
		}
	}
	if len(table.Columns) == 0 {
		return nil, fmt.Errorf("表 %s 没有列", table.Name)
	}
	return table, nil
}

func parseTableItem(table *Table, item string) error {
	normalized := normalizeSpace(item)
	upper := strings.ToUpper(normalized)
	if strings.HasPrefix(upper, "CONSTRAINT ") {
		rest := strings.TrimSpace(normalized[len("CONSTRAINT"):])
		parts := strings.Fields(rest)
		if len(parts) < 2 {
			return fmt.Errorf("无法解析命名约束: %s", normalized)
		}
		// 去掉约束名，保留后续约束定义。
		idx := strings.Index(rest, parts[1])
		if idx < 0 {
			return fmt.Errorf("无法解析命名约束: %s", normalized)
		}
		normalized = rest[idx:]
		upper = strings.ToUpper(normalized)
	}
	switch {
	case hasWordPrefix(upper, "PRIMARY KEY"):
		cols, err := parseColumnList(afterKeyword(normalized, "PRIMARY KEY"))
		if err != nil {
			return err
		}
		if len(table.PrimaryKey) > 0 {
			return errors.New("重复的 PRIMARY KEY")
		}
		table.PrimaryKey = cols
		return nil
	case hasWordPrefix(upper, "UNIQUE"):
		cols, err := parseColumnList(afterKeyword(normalized, "UNIQUE"))
		if err != nil {
			return err
		}
		table.Uniques = append(table.Uniques, strings.Join(cols, ","))
		return nil
	case hasWordPrefix(upper, "CHECK"):
		expr, _, err := parseBalancedAfter(normalized, "CHECK")
		if err != nil {
			return err
		}
		table.Checks = append(table.Checks, normalizeExpr(expr))
		return nil
	case hasWordPrefix(upper, "FOREIGN KEY"):
		fk, err := parseForeignKey(normalized)
		if err != nil {
			return err
		}
		table.ForeignKeys = append(table.ForeignKeys, fk)
		return nil
	}

	parts := strings.Fields(normalized)
	if len(parts) < 2 {
		return fmt.Errorf("无法解析列定义: %s", normalized)
	}
	columnName := parts[0]
	if !simpleNamePattern.MatchString(columnName) {
		return fmt.Errorf("非法列名 %q", columnName)
	}
	if _, exists := table.Columns[columnName]; exists {
		return fmt.Errorf("重复列 %s", columnName)
	}
	rawType := strings.ToUpper(parts[1])
	family, err := typeFamily(rawType)
	if err != nil {
		return fmt.Errorf("列 %s: %w", columnName, err)
	}
	column := &Column{
		Name:       columnName,
		RawType:    rawType,
		TypeFamily: family,
	}
	rest := strings.TrimSpace(normalized[len(columnName)+1+len(parts[1]):])
	if err := parseColumnConstraints(table, column, rest); err != nil {
		return fmt.Errorf("列 %s: %w", columnName, err)
	}
	table.Columns[columnName] = column
	table.ColumnOrder = append(table.ColumnOrder, columnName)
	return nil
}

func parseColumnConstraints(table *Table, column *Column, rest string) error {
	s := rest
	for {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		upper := strings.ToUpper(s)
		switch {
		case hasWordPrefix(upper, "NOT NULL"):
			column.NotNull = true
			s = afterKeyword(s, "NOT NULL")
		case hasWordPrefix(upper, "NULL"):
			s = afterKeyword(s, "NULL")
		case hasWordPrefix(upper, "PRIMARY KEY"):
			if len(table.PrimaryKey) > 0 {
				return errors.New("重复的 PRIMARY KEY")
			}
			table.PrimaryKey = []string{column.Name}
			s = afterKeyword(s, "PRIMARY KEY")
		case hasWordPrefix(upper, "UNIQUE"):
			table.Uniques = append(table.Uniques, column.Name)
			s = afterKeyword(s, "UNIQUE")
		case hasWordPrefix(upper, "DEFAULT"):
			s = strings.TrimSpace(afterKeyword(s, "DEFAULT"))
			value, remaining, err := readValue(s)
			if err != nil {
				return err
			}
			column.HasDefault = true
			column.Default = normalizeExpr(value)
			s = remaining
		case hasWordPrefix(upper, "CHECK"):
			expr, remaining, err := parseBalancedAfter(s, "CHECK")
			if err != nil {
				return err
			}
			column.Checks = append(column.Checks, normalizeExpr(expr))
			s = remaining
		case hasWordPrefix(upper, "REFERENCES"):
			fk, consumed, err := parseColumnReference(column.Name, s)
			if err != nil {
				return err
			}
			table.ForeignKeys = append(table.ForeignKeys, fk)
			s = strings.TrimSpace(s[consumed:])
		case hasWordPrefix(upper, "GENERATED"):
			remaining, err := consumeKeywordSequence(s, []string{"GENERATED", "BY", "DEFAULT", "AS", "IDENTITY"})
			if err != nil {
				return err
			}
			column.Auto = true
			column.AutoStyle = "identity"
			s = remaining
		case hasWordPrefix(upper, "AUTOINCREMENT"):
			column.Auto = true
			column.AutoStyle = "autoincrement"
			s = afterKeyword(s, "AUTOINCREMENT")
		case hasWordPrefix(upper, "COLLATE"):
			_, remaining, err := readValue(strings.TrimSpace(afterKeyword(s, "COLLATE")))
			if err != nil {
				return err
			}
			s = remaining
		case hasWordPrefix(upper, "CONSTRAINT"):
			s = strings.TrimSpace(afterKeyword(s, "CONSTRAINT"))
			_, remaining, err := readValue(s)
			if err != nil {
				return err
			}
			s = remaining
		default:
			return fmt.Errorf("无法解析约束: %s", truncate(s, 80))
		}
	}
}

func parseColumnReference(columnName, s string) (ForeignKey, int, error) {
	upper := strings.ToUpper(s)
	prefix := "REFERENCES"
	if !hasWordPrefix(upper, prefix) {
		return ForeignKey{}, 0, errors.New("缺少 REFERENCES")
	}
	pos := len(prefix)
	pos += leadingSpaceLen(s[pos:])
	rest := s[pos:]
	match := regexp.MustCompile(`^([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)`).FindStringSubmatch(rest)
	if match == nil {
		return ForeignKey{}, 0, fmt.Errorf("无法解析 REFERENCES: %s", truncate(s, 80))
	}
	refCols, err := parseColumnList("(" + match[2] + ")")
	if err != nil {
		return ForeignKey{}, 0, err
	}
	pos += len(match[0])
	remaining := rest[len(match[0]):]
	onDelete, onUpdate, actionConsumed, err := parseReferenceActions(remaining)
	if err != nil {
		return ForeignKey{}, 0, err
	}
	pos += actionConsumed
	fk := ForeignKey{
		Columns:    []string{columnName},
		RefTable:   match[1],
		RefColumns: refCols,
		OnDelete:   onDelete,
		OnUpdate:   onUpdate,
	}
	return fk, pos, nil
}

func parseForeignKey(normalized string) (ForeignKey, error) {
	rest := strings.TrimSpace(afterKeyword(normalized, "FOREIGN KEY"))
	cols, remaining, err := readParenIdentifiers(rest)
	if err != nil {
		return ForeignKey{}, err
	}
	remaining = strings.TrimSpace(remaining)
	if !hasWordPrefix(strings.ToUpper(remaining), "REFERENCES") {
		return ForeignKey{}, fmt.Errorf("无法解析 FOREIGN KEY: %s", normalized)
	}
	remaining = strings.TrimSpace(afterKeyword(remaining, "REFERENCES"))
	match := regexp.MustCompile(`^([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)`).FindStringSubmatch(remaining)
	if match == nil {
		return ForeignKey{}, fmt.Errorf("无法解析 FOREIGN KEY REFERENCES: %s", normalized)
	}
	refCols, err := parseColumnList("(" + match[2] + ")")
	if err != nil {
		return ForeignKey{}, err
	}
	remaining = remaining[len(match[0]):]
	onDelete, onUpdate, actionConsumed, err := parseReferenceActions(remaining)
	if err != nil {
		return ForeignKey{}, err
	}
	if strings.TrimSpace(remaining[actionConsumed:]) != "" {
		return ForeignKey{}, fmt.Errorf("FOREIGN KEY 存在未解析尾部: %s", normalized)
	}
	return ForeignKey{
		Columns:    cols,
		RefTable:   match[1],
		RefColumns: refCols,
		OnDelete:   onDelete,
		OnUpdate:   onUpdate,
	}, nil
}

func parseReferenceActions(rest string) (onDelete, onUpdate string, consumed int, err error) {
	onDelete = "no action"
	onUpdate = "no action"
	pos := 0
	for {
		pos += leadingSpaceLen(rest[pos:])
		upper := strings.ToUpper(rest[pos:])
		switch {
		case hasWordPrefix(upper, "ON DELETE"):
			pos += len("ON DELETE")
			pos += leadingSpaceLen(rest[pos:])
			action, n := readReferenceAction(rest[pos:])
			if action == "" {
				return "", "", 0, fmt.Errorf("无法解析 ON DELETE 动作: %s", truncate(rest, 60))
			}
			onDelete = action
			pos += n
		case hasWordPrefix(upper, "ON UPDATE"):
			pos += len("ON UPDATE")
			pos += leadingSpaceLen(rest[pos:])
			action, n := readReferenceAction(rest[pos:])
			if action == "" {
				return "", "", 0, fmt.Errorf("无法解析 ON UPDATE 动作: %s", truncate(rest, 60))
			}
			onUpdate = action
			pos += n
		default:
			return onDelete, onUpdate, pos, nil
		}
	}
}

func readReferenceAction(s string) (string, int) {
	for _, action := range []string{"SET NULL", "SET DEFAULT", "NO ACTION", "RESTRICT", "CASCADE"} {
		if hasWordPrefix(strings.ToUpper(s), action) {
			return strings.ToLower(action), len(action)
		}
	}
	return "", 0
}

func parseCreateIndex(statement string) (*Index, error) {
	match := createIndexPattern.FindStringSubmatch(strings.TrimSpace(statement))
	if match == nil {
		return nil, fmt.Errorf("无法解析建索引语句: %s", truncate(normalizeSpace(statement), 120))
	}
	cols, err := parseColumnList("(" + match[4] + ")")
	if err != nil {
		return nil, err
	}
	index := &Index{
		Name:    match[2],
		Table:   match[3],
		Unique:  strings.TrimSpace(match[1]) != "",
		Columns: cols,
		Where:   normalizeExpr(match[5]),
	}
	return index, nil
}

func parseColumnList(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
		return nil, fmt.Errorf("列清单缺少括号: %s", truncate(s, 60))
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, errors.New("列清单为空")
	}
	parts := strings.Split(inner, ",")
	cols := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if !simpleNamePattern.MatchString(name) {
			return nil, fmt.Errorf("非法列名 %q", name)
		}
		cols = append(cols, name)
	}
	return cols, nil
}

func readParenIdentifiers(s string) ([]string, string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "(") {
		return nil, "", fmt.Errorf("缺少左括号: %s", truncate(s, 60))
	}
	depth := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				depth++
			}
		case ')':
			if !inQuote {
				depth--
				if depth == 0 {
					cols, err := parseColumnList(s[:i+1])
					if err != nil {
						return nil, "", err
					}
					return cols, s[i+1:], nil
				}
			}
		}
	}
	return nil, "", fmt.Errorf("括号未闭合: %s", truncate(s, 60))
}

func parseBalancedAfter(s, keyword string) (string, string, error) {
	rest := strings.TrimSpace(afterKeyword(s, keyword))
	if !strings.HasPrefix(rest, "(") {
		return "", "", fmt.Errorf("缺少 CHECK 左括号: %s", truncate(s, 80))
	}
	depth := 0
	inQuote := false
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '\'':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				depth++
			}
		case ')':
			if !inQuote {
				depth--
				if depth == 0 {
					return rest[:i+1], strings.TrimSpace(rest[i+1:]), nil
				}
			}
		}
	}
	return "", "", fmt.Errorf("括号未闭合: %s", truncate(s, 80))
}

func leadingSpaceLen(s string) int {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func readValue(s string) (string, string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", errors.New("缺少值")
	}
	if s[0] == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				return s[:i+1], strings.TrimSpace(s[i+1:]), nil
			}
		}
		return "", "", errors.New("字符串默认值未闭合")
	}
	if s[0] == '(' {
		depth := 0
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					return s[:i+1], strings.TrimSpace(s[i+1:]), nil
				}
			}
		}
		return "", "", errors.New("默认值括号未闭合")
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' {
			return s[:i], strings.TrimSpace(s[i:]), nil
		}
	}
	return s, "", nil
}

func splitTopLevel(s string, separator byte) ([]string, error) {
	var items []string
	var current strings.Builder
	depth := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			current.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					current.WriteByte(s[i])
					continue
				}
				inQuote = false
			}
			continue
		}
		switch ch {
		case '\'':
			inQuote = true
			current.WriteByte(ch)
		case '(':
			depth++
			current.WriteByte(ch)
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("多余的右括号")
			}
			current.WriteByte(ch)
		case separator:
			if depth == 0 {
				items = append(items, current.String())
				current.Reset()
			} else {
				current.WriteByte(ch)
			}
		default:
			current.WriteByte(ch)
		}
	}
	if inQuote {
		return nil, errors.New("字符串字面量未闭合")
	}
	if depth != 0 {
		return nil, errors.New("括号未闭合")
	}
	items = append(items, current.String())
	return items, nil
}

func compareSchemas(sqliteSchema, pgSchema *Schema) []string {
	var problems []string
	allTables := map[string]bool{}
	for name := range sqliteSchema.Tables {
		allTables[name] = true
	}
	for name := range pgSchema.Tables {
		allTables[name] = true
	}
	tableNames := sortedKeys(allTables)
	for _, name := range tableNames {
		sqliteTable, okSQLite := sqliteSchema.Tables[name]
		pgTable, okPG := pgSchema.Tables[name]
		if !okSQLite {
			problems = append(problems, fmt.Sprintf("表 %s 仅存在于 PostgreSQL", name))
			continue
		}
		if !okPG {
			problems = append(problems, fmt.Sprintf("表 %s 仅存在于 SQLite", name))
			continue
		}
		problems = append(problems, compareTables(sqliteTable, pgTable)...)
	}

	allIndexes := map[string]bool{}
	for name := range sqliteSchema.Indexes {
		allIndexes[name] = true
	}
	for name := range pgSchema.Indexes {
		allIndexes[name] = true
	}
	for _, name := range sortedKeys(allIndexes) {
		sqliteIndex, okSQLite := sqliteSchema.Indexes[name]
		pgIndex, okPG := pgSchema.Indexes[name]
		if !okSQLite {
			problems = append(problems, fmt.Sprintf("索引 %s 仅存在于 PostgreSQL", name))
			continue
		}
		if !okPG {
			problems = append(problems, fmt.Sprintf("索引 %s 仅存在于 SQLite", name))
			continue
		}
		if sqliteIndex.Unique != pgIndex.Unique || sqliteIndex.Table != pgIndex.Table ||
			strings.Join(sqliteIndex.Columns, ",") != strings.Join(pgIndex.Columns, ",") ||
			sqliteIndex.Where != pgIndex.Where {
			problems = append(problems, fmt.Sprintf("索引 %s 形状不一致: SQLite=%+v PostgreSQL=%+v", name, sqliteIndex, pgIndex))
		}
	}
	return problems
}

func compareTables(sqliteTable, pgTable *Table) []string {
	var problems []string
	name := sqliteTable.Name

	allColumns := map[string]bool{}
	for column := range sqliteTable.Columns {
		allColumns[column] = true
	}
	for column := range pgTable.Columns {
		allColumns[column] = true
	}
	for _, columnName := range sortedKeys(allColumns) {
		sqliteColumn, okSQLite := sqliteTable.Columns[columnName]
		pgColumn, okPG := pgTable.Columns[columnName]
		if !okSQLite {
			problems = append(problems, fmt.Sprintf("表 %s 列 %s 仅存在于 PostgreSQL", name, columnName))
			continue
		}
		if !okPG {
			problems = append(problems, fmt.Sprintf("表 %s 列 %s 仅存在于 SQLite", name, columnName))
			continue
		}
		if sqliteColumn.TypeFamily != pgColumn.TypeFamily {
			problems = append(problems, fmt.Sprintf("表 %s 列 %s 类型族不一致: %s/%s vs %s/%s", name, columnName, sqliteColumn.RawType, sqliteColumn.TypeFamily, pgColumn.RawType, pgColumn.TypeFamily))
		}
		if sqliteColumn.NotNull != pgColumn.NotNull {
			problems = append(problems, fmt.Sprintf("表 %s 列 %s 可空性不一致: SQLite NOT NULL=%v PostgreSQL NOT NULL=%v", name, columnName, sqliteColumn.NotNull, pgColumn.NotNull))
		}
		if sqliteColumn.Auto != pgColumn.Auto {
			problems = append(problems, fmt.Sprintf("表 %s 列 %s 自增属性不一致", name, columnName))
		}
		if sqliteColumn.HasDefault != pgColumn.HasDefault || sqliteColumn.Default != pgColumn.Default {
			problems = append(problems, fmt.Sprintf("表 %s 列 %s 默认值不一致: SQLite=%v/%q PostgreSQL=%v/%q", name, columnName, sqliteColumn.HasDefault, sqliteColumn.Default, pgColumn.HasDefault, pgColumn.Default))
		}
		if strings.Join(sortedCopy(sqliteColumn.Checks), "|") != strings.Join(sortedCopy(pgColumn.Checks), "|") {
			problems = append(problems, fmt.Sprintf("表 %s 列 %s CHECK 约束不一致", name, columnName))
		}
	}

	if strings.Join(sqliteTable.PrimaryKey, ",") != strings.Join(pgTable.PrimaryKey, ",") {
		problems = append(problems, fmt.Sprintf("表 %s 主键不一致: SQLite=%v PostgreSQL=%v", name, sqliteTable.PrimaryKey, pgTable.PrimaryKey))
	}
	if strings.Join(sortedCopy(sqliteTable.Uniques), "|") != strings.Join(sortedCopy(pgTable.Uniques), "|") {
		problems = append(problems, fmt.Sprintf("表 %s 唯一约束不一致: SQLite=%v PostgreSQL=%v", name, sqliteTable.Uniques, pgTable.Uniques))
	}
	sqliteFKs := foreignKeyKeys(sqliteTable.ForeignKeys)
	pgFKs := foreignKeyKeys(pgTable.ForeignKeys)
	if strings.Join(sqliteFKs, "|") != strings.Join(pgFKs, "|") {
		problems = append(problems, fmt.Sprintf("表 %s 外键不一致: SQLite=%v PostgreSQL=%v", name, sqliteFKs, pgFKs))
	}
	if strings.Join(sortedCopy(sqliteTable.Checks), "|") != strings.Join(sortedCopy(pgTable.Checks), "|") {
		problems = append(problems, fmt.Sprintf("表 %s 表级 CHECK 约束不一致", name))
	}
	return problems
}

func validateSchema(schema *Schema, dialect string) []string {
	var problems []string
	if dialect == "postgres" && len(schema.Pragmas) > 0 {
		for _, pragma := range schema.Pragmas {
			problems = append(problems, fmt.Sprintf("postgres: 不允许 PRAGMA 语句（仅 SQLite 允许）: %s", pragma))
		}
	}
	for _, tableName := range sortedTableKeys(schema.Tables) {
		table := schema.Tables[tableName]
		if len(table.PrimaryKey) == 0 {
			problems = append(problems, fmt.Sprintf("%s: 表 %s 缺少主键", dialect, tableName))
		}
		for _, pkColumn := range table.PrimaryKey {
			column, exists := table.Columns[pkColumn]
			if !exists {
				problems = append(problems, fmt.Sprintf("%s: 表 %s 主键列 %s 不存在", dialect, tableName, pkColumn))
				continue
			}
			if !column.NotNull {
				problems = append(problems, fmt.Sprintf("%s: 表 %s 主键列 %s 未显式 NOT NULL", dialect, tableName, pkColumn))
			}
		}
		for _, columnName := range sortedColumnKeys(table.Columns) {
			column := table.Columns[columnName]
			if forbiddenPlaintextColumn(columnName) {
				problems = append(problems, fmt.Sprintf("%s: 表 %s 禁止明文秘密列 %s（应使用加密信封列 *_encrypted）", dialect, tableName, columnName))
			}
			switch dialect {
			case "sqlite":
				if column.RawType != "INTEGER" && column.RawType != "TEXT" {
					problems = append(problems, fmt.Sprintf("sqlite: 表 %s 列 %s 使用了非预期类型 %s", tableName, columnName, column.RawType))
				}
				if column.Auto && column.AutoStyle != "autoincrement" {
					problems = append(problems, fmt.Sprintf("sqlite: 表 %s 列 %s 自增写法不是 AUTOINCREMENT", tableName, columnName))
				}
			case "postgres":
				if column.RawType != "BIGINT" && column.RawType != "TEXT" {
					problems = append(problems, fmt.Sprintf("postgres: 表 %s 列 %s 使用了非预期类型 %s", tableName, columnName, column.RawType))
				}
				if column.Auto && column.AutoStyle != "identity" {
					problems = append(problems, fmt.Sprintf("postgres: 表 %s 列 %s 自增写法不是 IDENTITY", tableName, columnName))
				}
				if isWideIntegerColumn(columnName) && column.RawType != "BIGINT" {
					problems = append(problems, fmt.Sprintf("postgres: 表 %s 列 %s 必须使用 BIGINT", tableName, columnName))
				}
				if strings.Contains(strings.ToUpper(column.Default), "AUTOINCREMENT") {
					problems = append(problems, fmt.Sprintf("postgres: 表 %s 列 %s 含 SQLite 专有写法", tableName, columnName))
				}
			}
		}
		for _, unique := range table.Uniques {
			for _, columnName := range strings.Split(unique, ",") {
				columnName = strings.TrimSpace(columnName)
				if _, exists := table.Columns[columnName]; !exists {
					problems = append(problems, fmt.Sprintf("%s: 表 %s 唯一约束引用不存在的列 %s", dialect, tableName, columnName))
				}
			}
		}
		for _, fk := range table.ForeignKeys {
			for _, localColumn := range fk.Columns {
				if _, exists := table.Columns[localColumn]; !exists {
					problems = append(problems, fmt.Sprintf("%s: 表 %s 外键引用不存在的本地列 %s", dialect, tableName, localColumn))
				}
			}
			refTable, exists := schema.Tables[fk.RefTable]
			if !exists {
				problems = append(problems, fmt.Sprintf("%s: 表 %s 外键引用不存在的表 %s", dialect, tableName, fk.RefTable))
				continue
			}
			if len(fk.Columns) != len(fk.RefColumns) {
				problems = append(problems, fmt.Sprintf("%s: 表 %s 外键列数不匹配 %s -> %s", dialect, tableName, strings.Join(fk.Columns, ","), fk.RefTable))
			}
			for _, refColumn := range fk.RefColumns {
				if _, exists := refTable.Columns[refColumn]; !exists {
					problems = append(problems, fmt.Sprintf("%s: 表 %s 外键引用表 %s 中不存在的列 %s", dialect, tableName, fk.RefTable, refColumn))
				}
			}
		}
		if tableName == "event_outbox" {
			seq, exists := table.Columns["seq"]
			if !exists || !seq.Auto || !seq.NotNull || strings.Join(table.PrimaryKey, ",") != "seq" {
				problems = append(problems, fmt.Sprintf("%s: event_outbox.seq 必须是非空自增主键", dialect))
			}
		}
	}

	for _, indexName := range sortedIndexKeys(schema.Indexes) {
		index := schema.Indexes[indexName]
		table, exists := schema.Tables[index.Table]
		if !exists {
			problems = append(problems, fmt.Sprintf("%s: 索引 %s 引用了不存在的表 %s", dialect, indexName, index.Table))
			continue
		}
		for _, column := range index.Columns {
			if _, exists := table.Columns[column]; !exists {
				problems = append(problems, fmt.Sprintf("%s: 索引 %s 引用了表 %s 中不存在的列 %s", dialect, indexName, index.Table, column))
			}
		}
	}

	for tableName, columns := range requiredColumns {
		table, exists := schema.Tables[tableName]
		if !exists {
			problems = append(problems, fmt.Sprintf("%s: 缺少必需表 %s", dialect, tableName))
			continue
		}
		for _, columnName := range columns {
			if _, exists := table.Columns[columnName]; !exists {
				problems = append(problems, fmt.Sprintf("%s: 表 %s 缺少必需列 %s", dialect, tableName, columnName))
			}
		}
	}
	return problems
}

func forbiddenPlaintextColumn(name string) bool {
	switch name {
	case "code_verifier", "client_secret", "password", "private_key":
		return true
	default:
		return false
	}
}

func isWideIntegerColumn(name string) bool {
	if strings.HasSuffix(name, "_at") || strings.HasSuffix(name, "_seq") || strings.HasSuffix(name, "_bytes") {
		return true
	}
	switch name {
	case "seq", "term", "cpu_millis", "row_count":
		return true
	default:
		return false
	}
}

func typeFamily(rawType string) (string, error) {
	switch rawType {
	case "INTEGER", "INT", "BIGINT", "SMALLINT":
		return "integer", nil
	case "TEXT", "VARCHAR", "CLOB":
		return "text", nil
	case "BLOB", "BYTEA":
		return "blob", nil
	default:
		return "", fmt.Errorf("未知类型 %q", rawType)
	}
}

func hasWordPrefix(s, prefix string) bool {
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	if len(s) == len(prefix) {
		return true
	}
	next := s[len(prefix)]
	return next == ' ' || next == '\t' || next == '\n' || next == '\r' || next == '('
}

func afterKeyword(s, keyword string) string {
	return strings.TrimSpace(s[len(keyword):])
}

func consumeKeywordSequence(s string, keywords []string) (string, error) {
	remaining := s
	for _, keyword := range keywords {
		remaining = strings.TrimSpace(remaining)
		if !hasWordPrefix(strings.ToUpper(remaining), keyword) {
			return "", fmt.Errorf("期望关键字 %s: %s", keyword, truncate(s, 80))
		}
		remaining = remaining[len(keyword):]
	}
	return remaining, nil
}

func normalizeSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func normalizeExpr(s string) string {
	return normalizeSpace(strings.TrimSpace(s))
}

func foreignKeyKeys(fks []ForeignKey) []string {
	keys := make([]string, 0, len(fks))
	for _, fk := range fks {
		keys = append(keys, fk.key())
	}
	sort.Strings(keys)
	return keys
}

func sortedCopy(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func sortedTableKeys(tables map[string]*Table) []string {
	out := make([]string, 0, len(tables))
	for key := range tables {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func sortedColumnKeys(columns map[string]*Column) []string {
	out := make([]string, 0, len(columns))
	for key := range columns {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func sortedIndexKeys(indexes map[string]*Index) []string {
	out := make([]string, 0, len(indexes))
	for key := range indexes {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
