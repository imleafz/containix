package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/imleafz/containix/internal/schemashape"
	"github.com/imleafz/containix/schema"
)

type queryer interface {
	Query(ctx context.Context, query string, args ...any) (Rows, error)
	QueryRow(ctx context.Context, query string, args ...any) Row
}

type schemaObjects struct {
	tables      []string
	unsupported []string
	schemaName  string
}

// InitialSchemaFingerprint 返回嵌入单初始 schema 的规范化结构指纹（双方言等价）。
func InitialSchemaFingerprint(dialect Dialect) (string, error) {
	_, fp, err := expectedSchemaFor(dialect)
	return fp, err
}

func expectedSchemaFor(dialect Dialect) (*schemashape.Schema, string, error) {
	var ddl string
	switch dialect {
	case DialectSQLite:
		ddl = schema.SQLite()
	case DialectPostgres:
		ddl = schema.Postgres()
	default:
		return nil, "", ErrUnsupportedDialect
	}
	parsed, err := schemashape.Parse(ddl)
	if err != nil {
		return nil, "", fmt.Errorf("store: embedded schema DDL is invalid: %w", err)
	}
	fp, err := schemashape.Fingerprint(parsed)
	if err != nil {
		return nil, "", fmt.Errorf("store: embedded schema fingerprint failed: %w", err)
	}
	return parsed, fp, nil
}

// SchemaFingerprint 计算当前数据库实际 schema 的规范化结构指纹。
func (s *Store) SchemaFingerprint(ctx context.Context) (string, error) {
	if err := s.ensureOpen(); err != nil {
		return "", err
	}
	expected, _, err := expectedSchemaFor(s.dialect)
	if err != nil {
		return "", err
	}
	objects, err := listObjects(ctx, s, s.dialect, expected)
	if err != nil {
		return "", err
	}
	if len(objects.unsupported) > 0 {
		return "", unknownObjectsError(objects.unsupported)
	}
	actual, err := s.introspectSchema(ctx, s, objects.schemaName)
	if err != nil {
		return "", err
	}
	fp, err := schemashape.Fingerprint(actual)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrSchemaMismatch, err)
	}
	return fp, nil
}

// VerifySchema 校验当前数据库已经初始化为与嵌入 DDL 一致的初始 schema，
// 校验 schema_meta 单行与结构指纹；不做任何写入。
func (s *Store) VerifySchema(ctx context.Context) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	tx, err := s.Begin(ctx, &TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return s.verifyState(ctx, tx)
}

// Initialize 执行 v1.0.0 前的单初始 schema 初始化：
//   - 空库：事务内执行嵌入 DDL 并写入单行 schema_meta；
//   - 已初始化：幂等校验 schema_meta 与结构指纹，不改写任何结构；
//   - 存在未知对象、部分 schema、schema_meta 缺失/被篡改或指纹不一致：fail-closed。
func (s *Store) Initialize(ctx context.Context) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	tx, err := s.Begin(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()
	if s.dialect == DialectPostgres {
		if err := acquirePostgresInitializationLock(ctx, tx); err != nil {
			return err
		}
	}

	expected, expectedFP, err := expectedSchemaFor(s.dialect)
	if err != nil {
		return err
	}
	objects, err := listObjects(ctx, tx, s.dialect, expected)
	if err != nil {
		return err
	}
	if len(objects.tables) == 0 && len(objects.unsupported) == 0 {
		if err := applyInitialDDL(ctx, tx, s.dialect); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO schema_meta (id, schema_name, applied_at) VALUES (?, ?, ?)",
			1, schema.InitialSchemaName, time.Now().UTC().UnixMilli(),
		); err != nil {
			return err
		}
		if err := verifyStateWithExpected(ctx, tx, s.dialect, expected, expectedFP); err != nil {
			return err
		}
	} else {
		if err := verifyStateWithExpected(ctx, tx, s.dialect, expected, expectedFP); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

func acquirePostgresInitializationLock(ctx context.Context, tx Tx) error {
	// 事务级 advisory lock 串行化同一 database + schema 的初始化；事务结束自动释放。
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('containix-schema-initialize:' || current_database() || ':' || COALESCE(current_schema(), ''), 0))`)
	return err
}

func (s *Store) verifyState(ctx context.Context, q queryer) error {
	expected, expectedFP, err := expectedSchemaFor(s.dialect)
	if err != nil {
		return err
	}
	return verifyStateWithExpected(ctx, q, s.dialect, expected, expectedFP)
}

func verifyStateWithExpected(ctx context.Context, q queryer, dialect Dialect, expected *schemashape.Schema, expectedFP string) error {
	objects, err := listObjects(ctx, q, dialect, expected)
	if err != nil {
		return err
	}
	if len(objects.unsupported) > 0 {
		return unknownObjectsError(objects.unsupported)
	}
	existing := make(map[string]struct{}, len(objects.tables))
	var unknown []string
	for _, table := range objects.tables {
		existing[table] = struct{}{}
		if _, ok := expected.Tables[table]; !ok {
			unknown = append(unknown, table)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("%w: %s", ErrUnknownTables, strings.Join(unknown, ", "))
	}
	if _, exists := existing["schema_meta"]; !exists {
		return ErrSchemaMetaMissing
	}
	var missing []string
	for table := range expected.Tables {
		if _, ok := existing[table]; !ok {
			missing = append(missing, table)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("%w: missing tables: %s", ErrSchemaIncomplete, strings.Join(truncateList(missing, 8), ", "))
	}

	if err := validateSchemaMeta(ctx, q); err != nil {
		return err
	}
	s := &Store{dialect: dialect}
	actual, err := s.introspectSchema(ctx, q, objects.schemaName)
	if err != nil {
		return err
	}
	if err := validateStrictColumnTypes(dialect, actual); err != nil {
		return err
	}
	actualFP, err := schemashape.Fingerprint(actual)
	if err != nil {
		return fmt.Errorf("%w: cannot fingerprint database schema", ErrSchemaMismatch)
	}
	if actualFP != expectedFP {
		return fmt.Errorf("%w: expected %s, got %s", ErrSchemaMismatch, expectedFP, actualFP)
	}
	return nil
}

func validateStrictColumnTypes(dialect Dialect, schema *schemashape.Schema) error {
	tableNames := make([]string, 0, len(schema.Tables))
	for name := range schema.Tables {
		tableNames = append(tableNames, name)
	}
	sort.Strings(tableNames)
	for _, tableName := range tableNames {
		table := schema.Tables[tableName]
		colNames := make([]string, 0, len(table.Columns))
		for name := range table.Columns {
			colNames = append(colNames, name)
		}
		sort.Strings(colNames)
		for _, colName := range colNames {
			rawType := strings.TrimSpace(table.Columns[colName].RawType)
			if !strictColumnTypeAllowed(dialect, rawType) {
				return fmt.Errorf("%w: column %s.%s has disallowed %s type %q",
					ErrSchemaMismatch, tableName, colName, dialect, rawType)
			}
		}
	}
	return nil
}

func strictColumnTypeAllowed(dialect Dialect, rawType string) bool {
	upper := strings.ToUpper(strings.TrimSpace(rawType))
	switch dialect {
	case DialectSQLite:
		return upper == "INTEGER" || upper == "TEXT"
	case DialectPostgres:
		return upper == "BIGINT" || upper == "TEXT"
	default:
		return false
	}
}

func validateSchemaMeta(ctx context.Context, q queryer) error {
	rows, err := q.Query(ctx, "SELECT id, schema_name, applied_at FROM schema_meta ORDER BY id")
	if err != nil {
		return fmt.Errorf("%w: schema_meta query failed", ErrSchemaMetaInvalid)
	}
	defer func() { _ = rows.Close() }()
	type metaRow struct {
		id         int64
		schemaName string
		appliedAt  int64
	}
	var found []metaRow
	for rows.Next() {
		var row metaRow
		if err := rows.Scan(&row.id, &row.schemaName, &row.appliedAt); err != nil {
			return fmt.Errorf("%w: unreadable schema_meta", ErrSchemaMetaInvalid)
		}
		found = append(found, row)
		if len(found) > 1 {
			return ErrSchemaMetaInvalid
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: unreadable schema_meta", ErrSchemaMetaInvalid)
	}
	if len(found) == 0 {
		return ErrSchemaMetaMissing
	}
	row := found[0]
	if row.id != 1 || row.schemaName != schema.InitialSchemaName || row.appliedAt <= 0 {
		return ErrSchemaMetaInvalid
	}
	return nil
}

func unknownObjectsError(objects []string) error {
	sorted := append([]string(nil), objects...)
	sort.Strings(sorted)
	return fmt.Errorf("%w: %s", ErrUnknownTables, strings.Join(truncateList(sorted, 8), ", "))
}

func truncateList(items []string, max int) []string {
	if len(items) <= max {
		return items
	}
	out := append([]string(nil), items[:max]...)
	out = append(out, fmt.Sprintf("... (%d more)", len(items)-max))
	return out
}

func applyInitialDDL(ctx context.Context, tx Tx, dialect Dialect) error {
	var ddl string
	switch dialect {
	case DialectSQLite:
		ddl = schema.SQLite()
	case DialectPostgres:
		ddl = schema.Postgres()
	default:
		return ErrUnsupportedDialect
	}
	statements, err := schemashape.SplitStatements(ddl)
	if err != nil {
		return fmt.Errorf("store: embedded schema DDL is invalid: %w", err)
	}
	for _, statement := range statements {
		trimmed := strings.TrimSpace(statement)
		if trimmed == "" {
			continue
		}
		upper := strings.ToUpper(trimmed)
		if strings.HasPrefix(upper, "PRAGMA ") {
			if dialect == DialectPostgres {
				return errors.New("store: PRAGMA statement is not allowed in PostgreSQL DDL")
			}
			// SQLite PRAGMAs are configured on every connection via DSN and verified at open.
			continue
		}
		if _, err := tx.Exec(ctx, trimmed); err != nil {
			return err
		}
	}
	return nil
}

func listObjects(ctx context.Context, q queryer, dialect Dialect, expected *schemashape.Schema) (schemaObjects, error) {
	if dialect == DialectSQLite {
		return listSQLiteObjects(ctx, q)
	}
	return listPostgresObjects(ctx, q, expected)
}

func scanRows(ctx context.Context, q queryer, query string, args []any, scan func(Rows) error) error {
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		if err := scan(rows); err != nil {
			_ = rows.Close()
			return err
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	return rows.Close()
}

func listSQLiteObjects(ctx context.Context, q queryer) (schemaObjects, error) {
	rows, err := q.Query(ctx, `
		SELECT type, name FROM sqlite_master
		WHERE name NOT LIKE 'sqlite_%' AND type IN ('table', 'view', 'trigger')
		ORDER BY type, name`)
	if err != nil {
		return schemaObjects{}, err
	}
	defer func() { _ = rows.Close() }()
	var out schemaObjects
	for rows.Next() {
		var typ, name string
		if err := rows.Scan(&typ, &name); err != nil {
			return schemaObjects{}, err
		}
		if typ == "table" {
			out.tables = append(out.tables, name)
		} else {
			out.unsupported = append(out.unsupported, typ+":"+name)
		}
	}
	if err := rows.Err(); err != nil {
		return schemaObjects{}, err
	}
	return out, nil
}

func listPostgresObjects(ctx context.Context, q queryer, expected *schemashape.Schema) (schemaObjects, error) {
	var schemaName string
	if err := q.QueryRow(ctx, "SELECT COALESCE(current_schema(), '')").Scan(&schemaName); err != nil {
		return schemaObjects{}, err
	}
	if schemaName == "" {
		return schemaObjects{}, errors.New("store: no current PostgreSQL schema in search_path")
	}
	out := schemaObjects{schemaName: schemaName}

	if err := scanRows(ctx, q, `
		SELECT c.relname, c.relkind::text
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = ? AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
		ORDER BY c.relname`, []any{schemaName}, func(rows Rows) error {
		var name, kind string
		if err := rows.Scan(&name, &kind); err != nil {
			return err
		}
		if kind == "r" {
			out.tables = append(out.tables, name)
		} else {
			out.unsupported = append(out.unsupported, "relkind:"+kind+":"+name)
		}
		return nil
	}); err != nil {
		return schemaObjects{}, err
	}

	if err := scanRows(ctx, q, `
		SELECT c.relname, t.tgname
		FROM pg_trigger t
		JOIN pg_class c ON c.oid = t.tgrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = ? AND NOT t.tgisinternal
		ORDER BY c.relname, t.tgname`, []any{schemaName}, func(rows Rows) error {
		var tableName, triggerName string
		if err := rows.Scan(&tableName, &triggerName); err != nil {
			return err
		}
		out.unsupported = append(out.unsupported, "trigger:"+tableName+"."+triggerName)
		return nil
	}); err != nil {
		return schemaObjects{}, err
	}

	if err := scanRows(ctx, q, `
		SELECT DISTINCT p.proname
		FROM pg_proc p
		JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = ? AND p.prokind IN ('f', 'p', 'a', 'w')
		ORDER BY p.proname`, []any{schemaName}, func(rows Rows) error {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		out.unsupported = append(out.unsupported, "function:"+name)
		return nil
	}); err != nil {
		return schemaObjects{}, err
	}

	if err := scanRows(ctx, q, `
		SELECT c.relname,
		       COALESCE((
		           SELECT tc.relname || '.' || a.attname
		           FROM pg_depend d
		           JOIN pg_class tc ON tc.oid = d.refobjid
		           JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
		           WHERE d.classid = 'pg_class'::regclass
		             AND d.objid = c.oid
		             AND d.refclassid = 'pg_class'::regclass
		             AND d.deptype IN ('i', 'a')
		           ORDER BY CASE d.deptype WHEN 'i' THEN 0 ELSE 1 END
		           LIMIT 1
		       ), '')
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = ? AND c.relkind = 'S'
		ORDER BY c.relname`, []any{schemaName}, func(rows Rows) error {
		var name, owner string
		if err := rows.Scan(&name, &owner); err != nil {
			return err
		}
		allowed := false
		if owner != "" && expected != nil {
			if tableName, colName, ok := strings.Cut(owner, "."); ok {
				if table := expected.Tables[tableName]; table != nil {
					if col := table.Columns[colName]; col != nil && col.Auto {
						allowed = true
					}
				}
			}
		}
		if !allowed {
			out.unsupported = append(out.unsupported, "sequence:"+name)
		}
		return nil
	}); err != nil {
		return schemaObjects{}, err
	}

	if err := scanRows(ctx, q, `
		SELECT t.typname, t.typtype::text
		FROM pg_type t
		JOIN pg_namespace n ON n.oid = t.typnamespace
		WHERE n.nspname = ?
		  AND t.typtype IN ('e', 'd', 'c', 'r', 'm')
		  AND NOT (
		      t.typtype = 'c' AND EXISTS (
		          SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid AND c.relkind <> 'c'
		      )
		  )
		ORDER BY t.typname`, []any{schemaName}, func(rows Rows) error {
		var name, typType string
		if err := rows.Scan(&name, &typType); err != nil {
			return err
		}
		out.unsupported = append(out.unsupported, "type:"+typType+":"+name)
		return nil
	}); err != nil {
		return schemaObjects{}, err
	}

	return out, nil
}

func (s *Store) introspectSchema(ctx context.Context, q queryer, schemaName string) (*schemashape.Schema, error) {
	if s.dialect == DialectSQLite {
		return introspectSQLite(ctx, q)
	}
	return introspectPostgres(ctx, q, schemaName)
}

func introspectSQLite(ctx context.Context, q queryer) (*schemashape.Schema, error) {
	rows, err := q.Query(ctx, `
		SELECT type, name, sql FROM sqlite_master
		WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL
		ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ddl strings.Builder
	for rows.Next() {
		var typ, name, sqlText string
		if err := rows.Scan(&typ, &name, &sqlText); err != nil {
			return nil, err
		}
		ddl.WriteString(sqlText)
		ddl.WriteString(";\n")
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	parsed, err := schemashape.Parse(ddl.String())
	if err != nil {
		return nil, fmt.Errorf("%w: sqlite catalog DDL cannot be parsed", ErrSchemaMismatch)
	}
	return parsed, nil
}

func introspectPostgres(ctx context.Context, q queryer, schemaName string) (*schemashape.Schema, error) {
	out := &schemashape.Schema{
		Tables:  make(map[string]*schemashape.Table),
		Indexes: make(map[string]*schemashape.Index),
	}

	columnRows, err := q.Query(ctx, `
		SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
		       a.attnotnull, a.attidentity <> '', d.adbin IS NOT NULL,
		       COALESCE(pg_get_expr(d.adbin, d.adrelid, true), '')
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = c.oid
		LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
		WHERE n.nspname = ? AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
		ORDER BY c.relname, a.attnum`, schemaName)
	if err != nil {
		return nil, err
	}
	for columnRows.Next() {
		var tableName, colName, rawType, defaultExpr string
		var notNull, auto, hasDefault bool
		if err := columnRows.Scan(&tableName, &colName, &rawType, &notNull, &auto, &hasDefault, &defaultExpr); err != nil {
			_ = columnRows.Close()
			return nil, err
		}
		family, err := schemashape.TypeFamily(rawType)
		if err != nil {
			_ = columnRows.Close()
			return nil, fmt.Errorf("%w: unsupported column type on %s.%s", ErrSchemaMismatch, tableName, colName)
		}
		table := out.Tables[tableName]
		if table == nil {
			table = &schemashape.Table{Name: tableName, Columns: make(map[string]*schemashape.Column)}
			out.Tables[tableName] = table
		}
		table.Columns[colName] = &schemashape.Column{
			Name:       colName,
			RawType:    rawType,
			TypeFamily: family,
			NotNull:    notNull,
			HasDefault: hasDefault,
			Default:    defaultExpr,
			Auto:       auto,
			AutoStyle:  map[bool]string{true: "identity", false: ""}[auto],
		}
		table.ColumnOrder = append(table.ColumnOrder, colName)
	}
	if err := columnRows.Err(); err != nil {
		_ = columnRows.Close()
		return nil, err
	}
	if err := columnRows.Close(); err != nil {
		return nil, err
	}

	constraintRows, err := q.Query(ctx, `
		SELECT rel.relname, con.contype::text,
		       COALESCE(CASE WHEN con.contype IN ('p', 'u', 'f') THEN
		           (SELECT string_agg(a.attname, ',' ORDER BY k.ord)
		            FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
		            JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum)
		       END, ''),
		       COALESCE(CASE WHEN con.contype = 'f' THEN ref.relname ELSE '' END, ''),
		       COALESCE(CASE WHEN con.contype = 'f' THEN ref_ns.nspname ELSE '' END, ''),
		       COALESCE(CASE WHEN con.contype = 'f' THEN
		           (SELECT string_agg(a.attname, ',' ORDER BY k.ord)
		            FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
		            JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum)
		       END, ''),
		       COALESCE(con.confdeltype::text, ''),
		       COALESCE(con.confupdtype::text, ''),
		       COALESCE(CASE WHEN con.contype = 'c' THEN pg_get_expr(con.conbin, con.conrelid, true) ELSE '' END, ''),
		       con.condeferrable, con.condeferred, con.convalidated, con.connoinherit,
		       COALESCE(CASE WHEN con.contype = 'f' THEN con.confmatchtype::text ELSE '' END, '')
		FROM pg_constraint con
		JOIN pg_class rel ON rel.oid = con.conrelid
		JOIN pg_namespace ns ON ns.oid = rel.relnamespace
		LEFT JOIN pg_class ref ON ref.oid = con.confrelid
		LEFT JOIN pg_namespace ref_ns ON ref_ns.oid = ref.relnamespace
		WHERE ns.nspname = ? AND con.contype IN ('p', 'u', 'f', 'c')
		ORDER BY rel.relname, con.contype, con.conname`, schemaName)
	if err != nil {
		return nil, err
	}
	for constraintRows.Next() {
		var tableName, conType, colsCSV, refTable, refSchema, refColsCSV, delType, updType, checkExpr, matchType string
		var deferrable, deferred, validated, noInherit bool
		if err := constraintRows.Scan(&tableName, &conType, &colsCSV, &refTable, &refSchema, &refColsCSV, &delType, &updType, &checkExpr,
			&deferrable, &deferred, &validated, &noInherit, &matchType); err != nil {
			_ = constraintRows.Close()
			return nil, err
		}
		table := out.Tables[tableName]
		if table == nil {
			_ = constraintRows.Close()
			return nil, fmt.Errorf("%w: constraint on unknown table %s", ErrSchemaMismatch, tableName)
		}
		if deferrable || deferred || !validated || (conType == "c" && noInherit) || (conType == "f" && matchType != "s") {
			_ = constraintRows.Close()
			return nil, fmt.Errorf("%w: constraint metadata drifted on %s", ErrSchemaMismatch, tableName)
		}
		switch conType {
		case "p":
			table.PrimaryKey = splitColumnList(colsCSV)
		case "u":
			cols := splitColumnList(colsCSV)
			if len(cols) == 0 {
				_ = constraintRows.Close()
				return nil, fmt.Errorf("%w: unique constraint without columns on %s", ErrSchemaMismatch, tableName)
			}
			table.Uniques = append(table.Uniques, strings.Join(cols, ","))
		case "f":
			cols := splitColumnList(colsCSV)
			refCols := splitColumnList(refColsCSV)
			if len(cols) == 0 || len(refCols) == 0 || refTable == "" {
				_ = constraintRows.Close()
				return nil, fmt.Errorf("%w: malformed foreign key on %s", ErrSchemaMismatch, tableName)
			}
			ref := refTable
			if refSchema != "" && refSchema != schemaName {
				ref = refSchema + "." + refTable
			}
			onDelete, err := pgReferenceAction(delType)
			if err != nil {
				_ = constraintRows.Close()
				return nil, fmt.Errorf("%w: %v", ErrSchemaMismatch, err)
			}
			onUpdate, err := pgReferenceAction(updType)
			if err != nil {
				_ = constraintRows.Close()
				return nil, fmt.Errorf("%w: %v", ErrSchemaMismatch, err)
			}
			table.ForeignKeys = append(table.ForeignKeys, schemashape.ForeignKey{
				Columns:    cols,
				RefTable:   ref,
				RefColumns: refCols,
				OnDelete:   onDelete,
				OnUpdate:   onUpdate,
			})
		case "c":
			if strings.TrimSpace(checkExpr) == "" {
				_ = constraintRows.Close()
				return nil, fmt.Errorf("%w: empty check constraint on %s", ErrSchemaMismatch, tableName)
			}
			table.Checks = append(table.Checks, checkExpr)
		}
	}
	if err := constraintRows.Err(); err != nil {
		_ = constraintRows.Close()
		return nil, err
	}
	if err := constraintRows.Close(); err != nil {
		return nil, err
	}

	indexRows, err := q.Query(ctx, `
		SELECT rel.relname, idx.relname, ix.indisunique,
		       COALESCE((SELECT string_agg(a.attname, ',' ORDER BY k.ord)
		                 FROM unnest(ix.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
		                 JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.attnum
		                 WHERE k.ord <= ix.indnkeyatts), ''),
		       COALESCE(pg_get_expr(ix.indpred, ix.indrelid, true), ''),
		       am.amname::text, ix.indisvalid, ix.indnatts, ix.indnkeyatts, ix.indnullsnotdistinct
		FROM pg_index ix
		JOIN pg_class idx ON idx.oid = ix.indexrelid
		JOIN pg_am am ON am.oid = idx.relam
		JOIN pg_class rel ON rel.oid = ix.indrelid
		JOIN pg_namespace ns ON ns.oid = rel.relnamespace
		WHERE ns.nspname = ? AND rel.relkind = 'r'
		  AND NOT ix.indisprimary
		  AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = ix.indexrelid)
		ORDER BY idx.relname`, schemaName)
	if err != nil {
		return nil, err
	}
	for indexRows.Next() {
		var tableName, indexName, colsCSV, whereExpr, accessMethod string
		var unique, valid, nullsNotDistinct bool
		var totalAtts, keyAtts int64
		if err := indexRows.Scan(&tableName, &indexName, &unique, &colsCSV, &whereExpr,
			&accessMethod, &valid, &totalAtts, &keyAtts, &nullsNotDistinct); err != nil {
			_ = indexRows.Close()
			return nil, err
		}
		if accessMethod != "btree" || !valid || totalAtts != keyAtts || nullsNotDistinct {
			_ = indexRows.Close()
			return nil, fmt.Errorf("%w: index metadata drifted on %s", ErrSchemaMismatch, indexName)
		}
		cols := splitColumnList(colsCSV)
		if len(cols) == 0 {
			_ = indexRows.Close()
			return nil, fmt.Errorf("%w: index %s has no columns", ErrSchemaMismatch, indexName)
		}
		out.Indexes[indexName] = &schemashape.Index{
			Name:    indexName,
			Table:   tableName,
			Unique:  unique,
			Columns: cols,
			Where:   strings.TrimSpace(whereExpr),
		}
		out.IndexOrder = append(out.IndexOrder, indexName)
	}
	if err := indexRows.Err(); err != nil {
		_ = indexRows.Close()
		return nil, err
	}
	if err := indexRows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

func splitColumnList(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, strings.TrimSpace(part))
	}
	return out
}

func pgReferenceAction(code string) (string, error) {
	switch strings.TrimSpace(code) {
	case "", "a":
		return "no action", nil
	case "r":
		return "restrict", nil
	case "c":
		return "cascade", nil
	case "n":
		return "set null", nil
	case "d":
		return "set default", nil
	default:
		return "", fmt.Errorf("unsupported PostgreSQL reference action code %q", code)
	}
}
