package store

import (
	"context"
	"errors"
	"testing"
)

func TestSchemaTamperFailClosed(t *testing.T) {
	cases := []struct {
		name        string
		tamper      string
		want        error
		notRepaired func(t *testing.T, s *Store)
	}{
		{
			name:   "missing schema_meta row",
			tamper: "DELETE FROM schema_meta",
			want:   ErrSchemaMetaMissing,
			notRepaired: func(t *testing.T, s *Store) {
				if got := queryInt(t, s, "SELECT count(*) FROM schema_meta"); got != 0 {
					t.Fatalf("Initialize must not recreate schema_meta row, count=%d", got)
				}
			},
		},
		{
			name:   "tampered schema_name/version",
			tamper: "UPDATE schema_meta SET schema_name = 'containix-initial-v2'",
			want:   ErrSchemaMetaInvalid,
			notRepaired: func(t *testing.T, s *Store) {
				var name string
				if err := s.QueryRow(context.Background(), "SELECT schema_name FROM schema_meta WHERE id = 1").Scan(&name); err != nil {
					t.Fatalf("read schema_meta: %v", err)
				}
				if name != "containix-initial-v2" {
					t.Fatalf("Initialize modified tampered schema_name to %q", name)
				}
			},
		},
		{
			name:   "tampered applied_at",
			tamper: "UPDATE schema_meta SET applied_at = 0",
			want:   ErrSchemaMetaInvalid,
			notRepaired: func(t *testing.T, s *Store) {
				if got := queryInt(t, s, "SELECT applied_at FROM schema_meta WHERE id = 1"); got != 0 {
					t.Fatalf("Initialize modified tampered applied_at to %d", got)
				}
			},
		},
		{
			name:   "tampered schema_meta columns",
			tamper: "ALTER TABLE schema_meta RENAME COLUMN schema_name TO schema_title",
			want:   ErrSchemaMetaInvalid,
		},
		{
			name:   "missing schema_meta table",
			tamper: "DROP TABLE schema_meta",
			want:   ErrSchemaMetaMissing,
			notRepaired: func(t *testing.T, s *Store) {
				if tableExists(t, s, "schema_meta") {
					t.Fatal("Initialize must not recreate dropped schema_meta table")
				}
			},
		},
		{
			name:   "dropped index fingerprint mismatch",
			tamper: "DROP INDEX tasks_claim_idx",
			want:   ErrSchemaMismatch,
			notRepaired: func(t *testing.T, s *Store) {
				if indexExists(t, s, "tasks_claim_idx") {
					t.Fatal("Initialize must not repair dropped index")
				}
			},
		},
		{
			name:   "extra column fingerprint mismatch",
			tamper: "ALTER TABLE users ADD COLUMN unexpected TEXT",
			want:   ErrSchemaMismatch,
			notRepaired: func(t *testing.T, s *Store) {
				var n int64
				if s.dialect == DialectSQLite {
					n = queryInt(t, s, "SELECT count(*) FROM pragma_table_info('users') WHERE name = 'unexpected'")
				} else {
					n = queryInt(t, s, `SELECT count(*) FROM information_schema.columns
						WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'unexpected'`)
				}
				if n != 1 {
					t.Fatalf("expected tampered column to remain, got count=%d", n)
				}
			},
		},
		{
			name:   "dropped table incomplete schema",
			tamper: "DROP TABLE auth_challenges",
			want:   ErrSchemaIncomplete,
			notRepaired: func(t *testing.T, s *Store) {
				if tableExists(t, s, "auth_challenges") {
					t.Fatal("Initialize must not recreate dropped table")
				}
			},
		},
	}

	eachDialect(t, func(t *testing.T, dialect Dialect) {
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				db := newTestDB(t, dialect)
				s := db.init(t)
				mustExec(t, s, tc.tamper)

				if err := s.VerifySchema(context.Background()); !errors.Is(err, tc.want) {
					t.Fatalf("VerifySchema error=%v, want %v", err, tc.want)
				}
				if err := s.Initialize(context.Background()); !errors.Is(err, tc.want) {
					t.Fatalf("Initialize error=%v, want %v", err, tc.want)
				}
				if tc.notRepaired != nil {
					tc.notRepaired(t, s)
				}
			})
		}
	})
}

func TestSchemaRejectsUnknownTables(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		t.Run("fresh database", func(t *testing.T) {
			db := newTestDB(t, dialect)
			s := db.open(t)
			mustExec(t, s, "CREATE TABLE alien (id TEXT NOT NULL PRIMARY KEY)")
			if err := s.VerifySchema(context.Background()); !errors.Is(err, ErrUnknownTables) {
				t.Fatalf("VerifySchema error=%v, want ErrUnknownTables", err)
			}
			if err := s.Initialize(context.Background()); !errors.Is(err, ErrUnknownTables) {
				t.Fatalf("Initialize error=%v, want ErrUnknownTables", err)
			}
			if tableExists(t, s, "users") || tableExists(t, s, "schema_meta") {
				t.Fatal("Initialize must not create expected tables when unknown tables exist")
			}
		})
		t.Run("initialized database", func(t *testing.T) {
			db := newTestDB(t, dialect)
			s := db.init(t)
			mustExec(t, s, "CREATE TABLE alien (id TEXT NOT NULL PRIMARY KEY)")
			if err := s.Initialize(context.Background()); !errors.Is(err, ErrUnknownTables) {
				t.Fatalf("Initialize error=%v, want ErrUnknownTables", err)
			}
			if got := queryInt(t, s, "SELECT count(*) FROM schema_meta"); got != 1 {
				t.Fatalf("schema_meta row count=%d, want 1", got)
			}
		})
		t.Run("unknown view", func(t *testing.T) {
			db := newTestDB(t, dialect)
			s := db.open(t)
			mustExec(t, s, "CREATE VIEW alien_view AS SELECT 1 AS one")
			if err := s.Initialize(context.Background()); !errors.Is(err, ErrUnknownTables) {
				t.Fatalf("Initialize error=%v, want ErrUnknownTables", err)
			}
		})
	})
}

func TestSQLiteRejectsUnknownTrigger(t *testing.T) {
	db := newSQLiteTestDB(t)
	s := db.init(t)
	mustExec(t, s, "CREATE TRIGGER alien_trigger AFTER INSERT ON users BEGIN SELECT 1; END")
	ctx := context.Background()
	if err := s.VerifySchema(ctx); !errors.Is(err, ErrUnknownTables) {
		t.Fatalf("VerifySchema error=%v, want ErrUnknownTables", err)
	}
	if err := s.Initialize(ctx); !errors.Is(err, ErrUnknownTables) {
		t.Fatalf("Initialize error=%v, want ErrUnknownTables", err)
	}
}
