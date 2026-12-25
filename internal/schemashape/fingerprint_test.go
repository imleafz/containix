package schemashape_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/schemashape"
	"github.com/imleafz/containix/schema"
)

func TestEmbeddedSchemaMatchesFilesAndFingerprintParity(t *testing.T) {
	root := filepath.Join("..", "..", "schema")
	sqliteFile, err := os.ReadFile(filepath.Join(root, "sqlite.sql"))
	if err != nil {
		t.Fatal(err)
	}
	pgFile, err := os.ReadFile(filepath.Join(root, "pg.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if schema.SQLite() != string(sqliteFile) {
		t.Fatal("embedded SQLite DDL drifted from schema/sqlite.sql")
	}
	if schema.Postgres() != string(pgFile) {
		t.Fatal("embedded PostgreSQL DDL drifted from schema/pg.sql")
	}

	sqliteSchema, err := schemashape.Parse(schema.SQLite())
	if err != nil {
		t.Fatalf("parse embedded sqlite: %v", err)
	}
	pgSchema, err := schemashape.Parse(schema.Postgres())
	if err != nil {
		t.Fatalf("parse embedded postgres: %v", err)
	}
	if problems := schemashape.CompareSchemas(sqliteSchema, pgSchema); len(problems) > 0 {
		t.Fatalf("embedded schema shape parity problems:\n%s", strings.Join(problems, "\n"))
	}
	sqliteFP, err := schemashape.Fingerprint(sqliteSchema)
	if err != nil {
		t.Fatalf("fingerprint sqlite: %v", err)
	}
	pgFP, err := schemashape.Fingerprint(pgSchema)
	if err != nil {
		t.Fatalf("fingerprint postgres: %v", err)
	}
	if sqliteFP != pgFP {
		t.Fatalf("dialect-equivalent embedded schemas produced different fingerprints: sqlite=%s postgres=%s", sqliteFP, pgFP)
	}
	if !strings.HasPrefix(sqliteFP, "sha256:") || len(sqliteFP) != len("sha256:")+64 {
		t.Fatalf("unexpected fingerprint format: %q", sqliteFP)
	}
	again, err := schemashape.Fingerprint(sqliteSchema)
	if err != nil || again != sqliteFP {
		t.Fatalf("fingerprint is not deterministic: %q vs %q (%v)", again, sqliteFP, err)
	}
}

func TestFingerprintChangesOnStructuralDrift(t *testing.T) {
	sqliteSchema, err := schemashape.Parse(schema.SQLite())
	if err != nil {
		t.Fatal(err)
	}
	base, err := schemashape.Fingerprint(sqliteSchema)
	if err != nil {
		t.Fatal(err)
	}

	drift, err := schemashape.Parse(strings.Replace(schema.SQLite(),
		"CREATE INDEX IF NOT EXISTS tasks_claim_idx ON tasks (state, available_at, priority);", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	got, err := schemashape.Fingerprint(drift)
	if err != nil {
		t.Fatal(err)
	}
	if got == base {
		t.Fatal("dropping an index must change the fingerprint")
	}

	drift2, err := schemashape.Parse(strings.Replace(schema.SQLite(),
		"email               TEXT NOT NULL UNIQUE CHECK (email = lower(email))",
		"email               TEXT NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) > 3)", 1))
	if err != nil {
		t.Fatal(err)
	}
	got2, err := schemashape.Fingerprint(drift2)
	if err != nil {
		t.Fatal(err)
	}
	if got2 == base {
		t.Fatal("changing a CHECK constraint must change the fingerprint")
	}
}
