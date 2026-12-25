// 命令 tools/schemacheck 校验 SQLite 与 PostgreSQL 初始 DDL 的形状一致性与必需契约。
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/imleafz/containix/internal/schemashape"
)

// 类型与函数别名保留给同包测试使用；解析与校验逻辑统一位于 internal/schemashape。
type (
	Schema     = schemashape.Schema
	Table      = schemashape.Table
	ForeignKey = schemashape.ForeignKey
	Column     = schemashape.Column
	Index      = schemashape.Index
)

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
	return schemashape.CheckFiles(sqlitePath, pgPath)
}

func inspectFiles(sqlitePath, pgPath string) (*Schema, []string, error) {
	return schemashape.InspectFiles(sqlitePath, pgPath)
}

func parseFile(path string) (*Schema, error) {
	return schemashape.ParseFile(path)
}

func parseSQL(sql string) (*Schema, error) {
	return schemashape.Parse(sql)
}

func compareSchemas(sqliteSchema, pgSchema *Schema) []string {
	return schemashape.CompareSchemas(sqliteSchema, pgSchema)
}

func validateSchema(schema *Schema, dialect string) []string {
	return schemashape.ValidateSchema(schema, dialect)
}
