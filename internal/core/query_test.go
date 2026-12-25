package core

import (
	"net/url"
	"strings"
	"testing"
)

func TestParseFiltersWhitelist(t *testing.T) {
	rules := map[string]FilterRule{
		"status":       {Multi: true, MaxValues: 2, Allowed: []string{"queued", "failed", "succeeded"}},
		"created_from": {Validator: func(s string) bool { _, err := ParseRFC3339Millis(s); return err == nil }},
	}
	q := url.Values{
		"status":       {"failed,queued"},
		"created_from": {"2026-12-25T09:00:00.000Z"},
	}
	set, errs := ParseFilters(q, rules)
	if len(errs) != 0 || set.Get("status") != "failed" || len(set.GetAll("status")) != 2 {
		t.Fatalf("filters = %+v, errs = %+v", set, errs)
	}
	cases := []struct {
		name  string
		query url.Values
		field string
		code  FieldErrorCode
	}{
		{"unknown parameter", url.Values{"evil": {"1"}}, "evil", FieldUnknownParameter},
		{"duplicate parameter", url.Values{"status": {"failed", "queued"}}, "status", FieldDuplicate},
		{"duplicate value", url.Values{"status": {"failed,failed"}}, "status", FieldDuplicate},
		{"too many values", url.Values{"status": {"failed,queued,succeeded"}}, "status", FieldTooLong},
		{"empty value", url.Values{"status": {"failed,"}}, "status", FieldInvalidFormat},
		{"unsupported value", url.Values{"status": {"unknown"}}, "status", FieldUnsupportedValue},
		{"invalid time", url.Values{"created_from": {"not-a-time"}}, "created_from", FieldInvalidFormat},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, errs := ParseFilters(tc.query, rules)
			if len(errs) != 1 || errs[0].Field != tc.field || errs[0].Code != tc.code {
				t.Fatalf("errs = %+v, want %s/%s", errs, tc.field, tc.code)
			}
		})
	}
	set, errs = ParseFilters(url.Values{
		"created_from": {"2026-12-25T09:00:00.000Z"},
		"created_to":   {"2026-12-25T08:00:00.000Z"},
	}, map[string]FilterRule{
		"created_from": {}, "created_to": {},
	})
	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %+v", errs)
	}
	if rangeErrs := ValidateTimeRange(set, "created"); len(rangeErrs) != 1 || rangeErrs[0].Field != "created_to" || rangeErrs[0].Code != FieldOutOfRange {
		t.Fatalf("ValidateTimeRange = %+v", rangeErrs)
	}
}

func TestParseSort(t *testing.T) {
	allowed := map[string]bool{"created_at": true, "name": true, "id": true}
	terms, errs := ParseSort("-created_at,name", allowed)
	if len(errs) != 0 || len(terms) != 3 ||
		terms[0] != (SortTerm{"created_at", true}) ||
		terms[1] != (SortTerm{"name", false}) ||
		terms[2] != (SortTerm{IDField, false}) {
		t.Fatalf("terms = %+v, errs = %+v", terms, errs)
	}
	terms, errs = ParseSort("-id", allowed)
	if len(errs) != 0 || len(terms) != 1 || terms[0] != (SortTerm{"id", true}) {
		t.Fatalf("explicit id tiebreaker = %+v, %+v", terms, errs)
	}
	for _, tc := range []struct {
		raw  string
		code FieldErrorCode
	}{
		{"-secret_hash", FieldNotAllowed},
		{"--name", FieldInvalidFormat},
		{"name,name", FieldDuplicate},
		{"name,", FieldInvalidFormat},
	} {
		_, errs := ParseSort(tc.raw, allowed)
		if len(errs) == 0 || errs[0].Code != tc.code {
			t.Errorf("ParseSort(%q) = %+v, want %s", tc.raw, errs, tc.code)
		}
	}
}

func TestParseFields(t *testing.T) {
	allowed := map[string]bool{"name": true, "created_at": true, "status": true, "id": true}
	fields, errs := ParseFields("name,status", allowed)
	if len(errs) != 0 || strings.Join(fields, ",") != "id,name,status" {
		t.Fatalf("fields = %v, errs = %+v", fields, errs)
	}
	fields, errs = ParseFields("", allowed)
	if len(errs) != 0 || fields != nil {
		t.Fatalf("empty fields = %v, %+v", fields, errs)
	}
	many := make([]string, MaxFieldSelections+1)
	for i := range many {
		many[i] = "name"
	}
	if _, errs := ParseFields(strings.Join(many, ","), allowed); len(errs) != 1 || errs[0].Code != FieldTooLong {
		t.Fatalf("too many fields = %+v", errs)
	}
	for _, tc := range []struct {
		raw  string
		code FieldErrorCode
	}{
		{"password_hash", FieldNotAllowed},
		{"user.name", FieldNotAllowed},
		{"name,name", FieldDuplicate},
		{"name,", FieldNotAllowed},
	} {
		_, errs := ParseFields(tc.raw, allowed)
		if len(errs) == 0 || errs[0].Code != tc.code {
			t.Errorf("ParseFields(%q) = %+v, want %s", tc.raw, errs, tc.code)
		}
	}
}

func TestParseSearchText(t *testing.T) {
	if got, errs := ParseSearchText("nginx"); got != "nginx" || len(errs) != 0 {
		t.Fatalf("ParseSearchText = %q, %+v", got, errs)
	}
	if _, errs := ParseSearchText(""); len(errs) != 1 || errs[0].Code != FieldTooShort {
		t.Fatalf("empty q = %+v", errs)
	}
	if _, errs := ParseSearchText(strings.Repeat("a", MaxSearchLength+1)); len(errs) != 1 || errs[0].Code != FieldTooLong {
		t.Fatalf("long q = %+v", errs)
	}
	if _, errs := ParseSearchText("a\nb"); len(errs) != 1 || errs[0].Code != FieldInvalidFormat {
		t.Fatalf("control char q = %+v", errs)
	}
}
