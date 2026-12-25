// Package schema embeds the single initial SQLite and PostgreSQL DDL so runtime
// initialization never depends on the working directory or external files.
package schema

import _ "embed"

// InitialSchemaName is the schema_meta.schema_name value for the single initial schema.
const InitialSchemaName = "containix-initial"

//go:embed sqlite.sql
var sqliteDDL string

//go:embed pg.sql
var postgresDDL string

// SQLite returns the embedded SQLite initial DDL.
func SQLite() string { return sqliteDDL }

// Postgres returns the embedded PostgreSQL initial DDL.
func Postgres() string { return postgresDDL }
