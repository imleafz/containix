package schemashape

import "strings"

// TypeFamily maps a dialect type spelling (including PostgreSQL format_type
// modifiers such as "character varying(64)") to the canonical shape family.
func TypeFamily(raw string) (string, error) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if strings.HasPrefix(upper, "CHARACTER VARYING") {
		upper = "VARCHAR" + strings.TrimPrefix(upper, "CHARACTER VARYING")
	}
	if idx := strings.IndexByte(upper, '('); idx >= 0 {
		upper = strings.TrimSpace(upper[:idx])
	}
	if strings.HasPrefix(upper, "VARCHAR ") {
		upper = "VARCHAR"
	}
	return typeFamily(upper)
}
