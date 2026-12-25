package store

import (
	"strconv"
	"strings"
)

// rebind converts canonical '?' placeholders into PostgreSQL $1..$n positions.
// It skips quoted strings/identifiers, comments and dollar-quoted strings.
func rebind(query string) string {
	if !strings.Contains(query, "?") {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	position := 0
	for i := 0; i < len(query); {
		ch := query[i]
		switch ch {
		case '\'':
			j := i + 1
			for j < len(query) {
				if query[j] == '\'' {
					if j+1 < len(query) && query[j+1] == '\'' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
			b.WriteString(query[i:j])
			i = j
		case '"':
			j := i + 1
			for j < len(query) {
				if query[j] == '"' {
					if j+1 < len(query) && query[j+1] == '"' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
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
				end := strings.Index(query[i+2:], "*/")
				if end < 0 {
					b.WriteString(query[i:])
					return b.String()
				}
				j := i + 2 + end + 2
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
