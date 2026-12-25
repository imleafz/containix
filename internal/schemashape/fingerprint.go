package schemashape

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// FingerprintFormat identifies the canonical structural fingerprint format.
const FingerprintFormat = "containix-schema-shape-v1"

type fpSchema struct {
	Format  string    `json:"format"`
	Tables  []fpTable `json:"tables"`
	Indexes []fpIndex `json:"indexes"`
}

type fpTable struct {
	Name        string     `json:"name"`
	Columns     []fpColumn `json:"columns"`
	PrimaryKey  []string   `json:"primary_key"`
	Uniques     []string   `json:"uniques"`
	ForeignKeys []string   `json:"foreign_keys"`
	Checks      []string   `json:"checks"`
}

type fpColumn struct {
	Name       string `json:"name"`
	TypeFamily string `json:"type_family"`
	NotNull    bool   `json:"not_null"`
	Auto       bool   `json:"auto"`
	HasDefault bool   `json:"has_default"`
	Default    string `json:"default"`
}

type fpIndex struct {
	Name    string   `json:"name"`
	Table   string   `json:"table"`
	Unique  bool     `json:"unique"`
	Columns []string `json:"columns"`
	Where   string   `json:"where"`
}

// Fingerprint computes the deterministic structural fingerprint of a normalized
// schema. Dialect-equivalent SQLite/PostgreSQL shapes produce the same digest;
// table/column order, explicit versus table-level UNIQUE/CHECK placement and
// SQLite/PostgreSQL type spellings are normalized away per the schema shape rules.
func Fingerprint(schema *Schema) (string, error) {
	if schema == nil {
		return "", fmt.Errorf("nil schema")
	}
	out := fpSchema{Format: FingerprintFormat}
	tableNames := make([]string, 0, len(schema.Tables))
	for name := range schema.Tables {
		tableNames = append(tableNames, name)
	}
	sort.Strings(tableNames)
	for _, tableName := range tableNames {
		table := schema.Tables[tableName]
		fp := fpTable{Name: table.Name}
		if fp.Name == "" {
			fp.Name = tableName
		}
		colNames := make([]string, 0, len(table.Columns))
		checks := append([]string(nil), table.Checks...)
		for name, col := range table.Columns {
			colNames = append(colNames, name)
			checks = append(checks, col.Checks...)
		}
		sort.Strings(colNames)
		for _, colName := range colNames {
			col := table.Columns[colName]
			fc := fpColumn{
				Name:       colName,
				TypeFamily: col.TypeFamily,
				NotNull:    col.NotNull,
				Auto:       col.Auto,
				HasDefault: col.HasDefault,
			}
			if col.HasDefault {
				canonical, err := CanonicalExpr(col.Default)
				if err != nil {
					return "", fmt.Errorf("table %s column %s default: %w", tableName, colName, err)
				}
				fc.Default = canonical
			}
			fp.Columns = append(fp.Columns, fc)
		}
		fp.PrimaryKey = append([]string(nil), table.PrimaryKey...)
		fp.Uniques = append([]string(nil), table.Uniques...)
		sort.Strings(fp.Uniques)
		fp.ForeignKeys = foreignKeyKeys(table.ForeignKeys)
		canonicalChecks := make([]string, 0, len(checks))
		for _, check := range checks {
			canonical, err := CanonicalExpr(check)
			if err != nil {
				return "", fmt.Errorf("table %s check %q: %w", tableName, check, err)
			}
			canonicalChecks = append(canonicalChecks, canonical)
		}
		sort.Strings(canonicalChecks)
		fp.Checks = canonicalChecks
		out.Tables = append(out.Tables, fp)
	}

	indexNames := make([]string, 0, len(schema.Indexes))
	for name := range schema.Indexes {
		indexNames = append(indexNames, name)
	}
	sort.Strings(indexNames)
	for _, indexName := range indexNames {
		index := schema.Indexes[indexName]
		fp := fpIndex{
			Name:    index.Name,
			Table:   index.Table,
			Unique:  index.Unique,
			Columns: append([]string(nil), index.Columns...),
		}
		if fp.Name == "" {
			fp.Name = indexName
		}
		if strings.TrimSpace(index.Where) != "" {
			canonical, err := CanonicalExpr(index.Where)
			if err != nil {
				return "", fmt.Errorf("index %s predicate: %w", indexName, err)
			}
			fp.Where = canonical
		}
		out.Indexes = append(out.Indexes, fp)
	}
	data, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(FingerprintFormat+"\n"), data...))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}
