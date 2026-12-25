package schemashape

import (
	"strings"
	"testing"
)

func TestCanonicalExprEquivalentDialectForms(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
	}{
		{
			name: "in_vs_any_array_with_casts",
			a:    "scope IN ('personal', 'team')",
			b:    "scope = ANY (ARRAY['personal'::text, 'team'::text])",
		},
		{
			name: "numeric_in_vs_any_array",
			a:    "paused IN (0, 1)",
			b:    "paused = ANY (ARRAY[0::bigint, 1::bigint])",
		},
		{
			name: "between_vs_range_conjunction",
			a:    "port BETWEEN 1 AND 65535",
			b:    "port >= 1 AND port <= 65535",
		},
		{
			name: "between_reversed_range",
			a:    "port BETWEEN 1 AND 65535",
			b:    "port <= 65535 AND port >= 1",
		},
		{
			name: "boolean_parentheses_and_casts",
			a:    "(state = 'running' AND lease_id IS NOT NULL) OR (state <> 'running' AND lease_id IS NULL)",
			b:    "state = 'running'::text AND lease_id IS NOT NULL OR state <> 'running'::text AND lease_id IS NULL",
		},
		{
			name: "function_and_case",
			a:    "email = lower(email)",
			b:    "(EMAIL = LOWER(EMAIL))",
		},
		{
			name: "default_string_with_cast",
			a:    "'{}'",
			b:    "'{}'::text",
		},
		{
			name: "default_number_with_cast",
			a:    "0",
			b:    "0::bigint",
		},
		{
			name: "null_checks",
			a:    "last_test_ok IS NOT NULL",
			b:    "NOT (last_test_ok IS NULL)",
		},
		{
			name: "inequality_normalization",
			a:    "external_id <> ''",
			b:    "external_id != ''::text",
		},
		{
			name: "redundant_parentheses",
			a:    "(((id = 1)))",
			b:    "id = 1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca, err := CanonicalExpr(tc.a)
			if err != nil {
				t.Fatalf("canonicalize %q: %v", tc.a, err)
			}
			cb, err := CanonicalExpr(tc.b)
			if err != nil {
				t.Fatalf("canonicalize %q: %v", tc.b, err)
			}
			if ca != cb {
				t.Fatalf("expected equivalent canonical forms:\n  a=%s\n  b=%s", ca, cb)
			}
		})
	}
}

func TestCanonicalExprDistinguishesDifferentExpressions(t *testing.T) {
	a, err := CanonicalExpr("a >= 0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalExpr("a > 0")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("different comparison operators must not canonicalize identically")
	}
	if _, err := CanonicalExpr("a IN ("); err == nil {
		t.Fatal("expected malformed expression to fail")
	}
	if _, err := CanonicalExpr(""); err == nil {
		t.Fatal("expected empty expression to fail")
	}
	if _, err := CanonicalExpr("CASE WHEN a THEN 1 ELSE 0 END"); err == nil {
		t.Fatal("expected unsupported expression to fail closed")
	}
}

func TestTypeFamilyPostgresSpellings(t *testing.T) {
	for raw, want := range map[string]string{
		"text":                  "text",
		"character varying(64)": "text",
		"varchar(12)":           "text",
		"bigint":                "integer",
		"integer":               "integer",
		"smallint":              "integer",
		"bytea":                 "blob",
	} {
		got, err := TypeFamily(raw)
		if err != nil {
			t.Fatalf("TypeFamily(%q): %v", raw, err)
		}
		if got != want {
			t.Errorf("TypeFamily(%q)=%q want %q", raw, got, want)
		}
	}
	if _, err := TypeFamily("jsonb"); err == nil || !strings.Contains(err.Error(), "未知类型") {
		t.Fatalf("expected unsupported type error, got %v", err)
	}
}
