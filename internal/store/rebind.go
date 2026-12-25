package store

import (
	"strconv"
	"strings"
)

// rebind converts canonical '?' placeholders into PostgreSQL $1..$n positions.
// It skips quoted strings/identifiers, line/block comments (including nested
// block comments), E'...' escape strings, dollar-quoted strings, and the
// PostgreSQL JSON operators ?| and ?&.
//
// Limitation: the standalone PostgreSQL JSONB '?' operator is not
// distinguishable from a placeholder and must not be used here; the schema
// stores JSON in TEXT columns and the data model forbids JSONB-specific
// behaviour. Callers needing exotic PostgreSQL-only SQL should keep it in a
// separate internal helper rather than passing '?' to the shared Store API.
func rebind(query string) string {
	if !strings.Contains(query, "?") {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	position := 0
	for i := 0; i < len(query); {
		ch := query[i]
		if (ch == 'E' || ch == 'e') && i+1 < len(query) && query[i+1] == '\'' {
			if i == 0 || !isIdentPart(query[i-1]) {
				j := scanSingleQuoted(query, i+1, true)
				b.WriteString(query[i:j])
				i = j
				continue
			}
		}
		switch ch {
		case '\'':
			j := scanSingleQuoted(query, i, false)
			b.WriteString(query[i:j])
			i = j
		case '"':
			j := scanDoubleQuoted(query, i)
			b.WriteString(query[i:j])
			i = j
		case '-':
			if i+1 < len(query) && query[i+1] == '-' {
				j := i + 2
				for j < len(query) && query[j] != '\n' {
					j++
				}
				if j < len(query) {
					j++
				}
				b.WriteString(query[i:j])
				i = j
				continue
			}
			b.WriteByte(ch)
			i++
		case '/':
			if i+1 < len(query) && query[i+1] == '*' {
				j := scanBlockComment(query, i)
				b.WriteString(query[i:j])
				i = j
				continue
			}
			b.WriteByte(ch)
			i++
		case '$':
			if tagEnd := dollarQuoteTagEnd(query, i); tagEnd > 0 {
				tag := query[i:tagEnd]
				if closeIdx := strings.Index(query[tagEnd:], tag); closeIdx >= 0 {
					j := tagEnd + closeIdx + len(tag)
					b.WriteString(query[i:j])
					i = j
					continue
				}
			}
			b.WriteByte(ch)
			i++
		case '?':
			if i+1 < len(query) && (query[i+1] == '|' || query[i+1] == '&') {
				b.WriteByte('?')
				i++
				continue
			}
			position++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(position))
			i++
		default:
			b.WriteByte(ch)
			i++
		}
	}
	return b.String()
}

func isIdentPart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func scanSingleQuoted(s string, quoteIdx int, backslashEscapes bool) int {
	j := quoteIdx + 1
	for j < len(s) {
		if backslashEscapes && s[j] == '\\' && j+1 < len(s) {
			j += 2
			continue
		}
		if s[j] == '\'' {
			if j+1 < len(s) && s[j+1] == '\'' {
				j += 2
				continue
			}
			return j + 1
		}
		j++
	}
	return len(s)
}

func scanDoubleQuoted(s string, quoteIdx int) int {
	j := quoteIdx + 1
	for j < len(s) {
		if s[j] == '"' {
			if j+1 < len(s) && s[j+1] == '"' {
				j += 2
				continue
			}
			return j + 1
		}
		j++
	}
	return len(s)
}

func scanBlockComment(s string, start int) int {
	depth := 1
	j := start + 2
	for j < len(s) {
		if j+1 < len(s) {
			pair := s[j : j+2]
			switch pair {
			case "/*":
				depth++
				j += 2
				continue
			case "*/":
				depth--
				j += 2
				if depth == 0 {
					return j
				}
				continue
			}
		}
		j++
	}
	return len(s)
}

func isDollarTagStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isDollarTagPart(c byte) bool {
	return isDollarTagStart(c) || (c >= '0' && c <= '9')
}

func dollarQuoteTagEnd(s string, start int) int {
	if start >= len(s) || s[start] != '$' {
		return -1
	}
	i := start + 1
	if i < len(s) && s[i] == '$' {
		return i + 1
	}
	if i >= len(s) || !isDollarTagStart(s[i]) {
		return -1
	}
	i++
	for i < len(s) {
		ch := s[i]
		if ch == '$' {
			return i + 1
		}
		if !isDollarTagPart(ch) {
			return -1
		}
		i++
	}
	return -1
}
