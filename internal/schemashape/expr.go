package schemashape

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CanonicalExpr parses a restricted SQL expression (defaults, CHECK clauses,
// partial-index predicates and PostgreSQL catalog deparsed expressions) into a
// deterministic canonical string. Dialect-equivalent renderings such as
// `x IN (1,2)` and `x = ANY (ARRAY[1::bigint, 2::bigint])`, redundant
// parentheses, casts and implicit identifier case differences collapse to the
// same canonical form.
func CanonicalExpr(expr string) (string, error) {
	toks, err := lexExpr(expr)
	if err != nil {
		return "", err
	}
	p := &exprParser{toks: toks}
	node, err := p.parseOr()
	if err != nil {
		return "", err
	}
	if tok := p.peek(); tok.kind != tokEOF {
		return "", fmt.Errorf("unexpected token %q at position %d", tok.text, tok.pos)
	}
	return node.canonical(), nil
}

type exprTokKind int

const (
	tokEOF exprTokKind = iota
	tokIdent
	tokQuotedIdent
	tokNumber
	tokString
	tokOp
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokComma
	tokCast
)

type exprToken struct {
	kind exprTokKind
	text string
	pos  int
}

func lexExpr(s string) ([]exprToken, error) {
	var toks []exprToken
	for i := 0; i < len(s); {
		ch := s[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f':
			i++
		case ch == '-' && i+1 < len(s) && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case ch == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return nil, errors.New("unterminated block comment")
			}
			i += 2 + end + 2
		case ch == '\'':
			start := i
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal at position %d", start)
			}
			toks = append(toks, exprToken{kind: tokString, text: b.String(), pos: start})
		case ch == '"':
			start := i
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				if s[i] == '"' {
					if i+1 < len(s) && s[i+1] == '"' {
						b.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted identifier at position %d", start)
			}
			toks = append(toks, exprToken{kind: tokQuotedIdent, text: b.String(), pos: start})
		case ch >= '0' && ch <= '9':
			start := i
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			if i < len(s) && s[i] == '.' {
				i++
				for i < len(s) && s[i] >= '0' && s[i] <= '9' {
					i++
				}
			}
			toks = append(toks, exprToken{kind: tokNumber, text: normalizeExprNumber(s[start:i]), pos: start})
		case isIdentStart(ch):
			start := i
			i++
			for i < len(s) && isIdentPart(s[i]) {
				i++
			}
			toks = append(toks, exprToken{kind: tokIdent, text: s[start:i], pos: start})
		case ch == '(':
			toks = append(toks, exprToken{kind: tokLParen, text: "(", pos: i})
			i++
		case ch == ')':
			toks = append(toks, exprToken{kind: tokRParen, text: ")", pos: i})
			i++
		case ch == '[':
			toks = append(toks, exprToken{kind: tokLBracket, text: "[", pos: i})
			i++
		case ch == ']':
			toks = append(toks, exprToken{kind: tokRBracket, text: "]", pos: i})
			i++
		case ch == ',':
			toks = append(toks, exprToken{kind: tokComma, text: ",", pos: i})
			i++
		case ch == ':' && i+1 < len(s) && s[i+1] == ':':
			toks = append(toks, exprToken{kind: tokCast, text: "::", pos: i})
			i += 2
		default:
			start := i
			if i+1 < len(s) {
				two := s[i : i+2]
				if two == ">=" || two == "<=" || two == "<>" || two == "!=" {
					toks = append(toks, exprToken{kind: tokOp, text: two, pos: i})
					i += 2
					continue
				}
			}
			if strings.ContainsRune("=<>+-*/%", rune(ch)) {
				toks = append(toks, exprToken{kind: tokOp, text: string(ch), pos: i})
				i++
				continue
			}
			return nil, fmt.Errorf("unexpected character %q at position %d", ch, start)
		}
	}
	toks = append(toks, exprToken{kind: tokEOF, pos: len(s)})
	return toks, nil
}

func isIdentStart(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

func normalizeExprNumber(s string) string {
	if !strings.Contains(s, ".") {
		s = strings.TrimLeft(s, "0")
		if s == "" {
			return "0"
		}
		return s
	}
	parts := strings.SplitN(s, ".", 2)
	intPart := strings.TrimLeft(parts[0], "0")
	if intPart == "" {
		intPart = "0"
	}
	frac := strings.TrimRight(parts[1], "0")
	if frac == "" {
		return intPart
	}
	return intPart + "." + frac
}

type exprNode struct {
	op   string
	text string
	args []*exprNode
}

func litNode(kind, value string) *exprNode { return &exprNode{op: kind, text: value} }
func unaryNode(op string, arg *exprNode) *exprNode {
	if op == "not" {
		switch arg.op {
		case "isnull":
			return &exprNode{op: "notnull", args: arg.args}
		case "notnull":
			return &exprNode{op: "isnull", args: arg.args}
		}
	}
	return &exprNode{op: op, args: []*exprNode{arg}}
}
func binaryNode(op string, left, right *exprNode) *exprNode {
	return &exprNode{op: op, text: op, args: []*exprNode{left, right}}
}
func combineAssoc(op string, left, right *exprNode) *exprNode {
	var args []*exprNode
	if left.op == op {
		args = append(args, left.args...)
	} else {
		args = append(args, left)
	}
	if right.op == op {
		args = append(args, right.args...)
	} else {
		args = append(args, right)
	}
	return &exprNode{op: op, args: args}
}

func (n *exprNode) canonical() string {
	switch n.op {
	case "str":
		return "s:" + strconv.Quote(n.text)
	case "num":
		return "n:" + n.text
	case "null":
		return "null"
	case "bool":
		return "bool:" + n.text
	case "ident":
		return "id:" + strings.ToLower(n.text)
	case "qident":
		return "qid:" + strconv.Quote(n.text)
	case "call":
		args := make([]string, len(n.args))
		for i, arg := range n.args {
			args[i] = arg.canonical()
		}
		return "call:" + strings.ToLower(n.text) + "(" + strings.Join(args, ",") + ")"
	case "not", "isnull", "notnull", "neg":
		return n.op + "(" + n.args[0].canonical() + ")"
	case "cmp", "arith":
		return n.op + ":" + n.text + "(" + n.args[0].canonical() + "," + n.args[1].canonical() + ")"
	case "and", "or":
		parts := make([]string, len(n.args))
		for i, arg := range n.args {
			parts[i] = arg.canonical()
		}
		sort.Strings(parts)
		return n.op + "(" + strings.Join(parts, ",") + ")"
	case "in", "notin":
		left := n.args[0].canonical()
		items := make([]string, len(n.args)-1)
		for i, arg := range n.args[1:] {
			items[i] = arg.canonical()
		}
		sort.Strings(items)
		return n.op + "(" + left + ";[" + strings.Join(items, ",") + "])"
	default:
		return n.op + "()"
	}
}

type exprParser struct {
	toks []exprToken
	pos  int
}

func (p *exprParser) peek() exprToken { return p.toks[p.pos] }

func (p *exprParser) next() exprToken {
	tok := p.toks[p.pos]
	if tok.kind != tokEOF {
		p.pos++
	}
	return tok
}

func (p *exprParser) isKeyword(kw string) bool {
	tok := p.peek()
	return tok.kind == tokIdent && strings.EqualFold(tok.text, kw)
}

func (p *exprParser) acceptKeyword(kw string) bool {
	if p.isKeyword(kw) {
		p.pos++
		return true
	}
	return false
}

func (p *exprParser) acceptOp(op string) bool {
	tok := p.peek()
	if tok.kind == tokOp && tok.text == op {
		p.pos++
		return true
	}
	return false
}

func (p *exprParser) expectKeyword(kw string) error {
	if p.acceptKeyword(kw) {
		return nil
	}
	tok := p.peek()
	return fmt.Errorf("expected %s at position %d, got %q", kw, tok.pos, tok.text)
}

func (p *exprParser) expectKind(kind exprTokKind, label string) error {
	tok := p.peek()
	if tok.kind != kind {
		return fmt.Errorf("expected %s at position %d, got %q", label, tok.pos, tok.text)
	}
	p.pos++
	return nil
}

func (p *exprParser) parseOr() (*exprNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.acceptKeyword("OR") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = combineAssoc("or", left, right)
	}
	return left, nil
}

func (p *exprParser) parseAnd() (*exprNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.acceptKeyword("AND") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = combineAssoc("and", left, right)
	}
	return left, nil
}

func (p *exprParser) parseNot() (*exprNode, error) {
	if p.acceptKeyword("NOT") {
		arg, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return unaryNode("not", arg), nil
	}
	return p.parseComparison()
}

func isComparisonOp(op string) bool {
	switch op {
	case "=", "<>", "!=", "<", "<=", ">", ">=":
		return true
	default:
		return false
	}
}

func (p *exprParser) parseComparison() (*exprNode, error) {
	left, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	for {
		switch {
		case p.acceptKeyword("IS"):
			neg := p.acceptKeyword("NOT")
			if err := p.expectKeyword("NULL"); err != nil {
				return nil, err
			}
			if neg {
				left = unaryNode("notnull", left)
			} else {
				left = unaryNode("isnull", left)
			}
		case p.isKeyword("NOT") && p.peekAheadIsKeyword(1, "IN"):
			p.next()
			p.next()
			items, err := p.parseList(tokRParen)
			if err != nil {
				return nil, err
			}
			left = &exprNode{op: "notin", args: append([]*exprNode{left}, items...)}
		case p.isKeyword("NOT") && p.peekAheadIsKeyword(1, "BETWEEN"):
			p.next()
			p.next()
			left, err = p.parseBetween(left, true)
			if err != nil {
				return nil, err
			}
		case p.acceptKeyword("IN"):
			items, err := p.parseList(tokRParen)
			if err != nil {
				return nil, err
			}
			left = &exprNode{op: "in", args: append([]*exprNode{left}, items...)}
		case p.acceptKeyword("BETWEEN"):
			left, err = p.parseBetween(left, false)
			if err != nil {
				return nil, err
			}
		case p.peek().kind == tokOp && isComparisonOp(p.peek().text):
			op := p.next().text
			if op == "!=" {
				op = "<>"
			}
			if p.acceptKeyword("ANY") {
				if err := p.expectKind(tokLParen, "("); err != nil {
					return nil, err
				}
				if err := p.expectKeyword("ARRAY"); err != nil {
					return nil, err
				}
				items, err := p.parseList(tokRBracket)
				if err != nil {
					return nil, err
				}
				if err := p.expectKind(tokRParen, ")"); err != nil {
					return nil, err
				}
				switch op {
				case "=":
					left = &exprNode{op: "in", args: append([]*exprNode{left}, items...)}
				case "<>":
					left = &exprNode{op: "notin", args: append([]*exprNode{left}, items...)}
				default:
					return nil, fmt.Errorf("unsupported ANY comparison operator %q", op)
				}
				continue
			}
			right, err := p.parseAdditive()
			if err != nil {
				return nil, err
			}
			left = binaryNode("cmp", left, right)
			left.text = op
		default:
			return left, nil
		}
	}
}

func (p *exprParser) peekAheadIsKeyword(offset int, kw string) bool {
	idx := p.pos + offset
	if idx >= len(p.toks) {
		return false
	}
	tok := p.toks[idx]
	return tok.kind == tokIdent && strings.EqualFold(tok.text, kw)
}

func (p *exprParser) parseBetween(left *exprNode, negate bool) (*exprNode, error) {
	low, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	if err := p.expectKeyword("AND"); err != nil {
		return nil, err
	}
	high, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	cond := combineAssoc("and",
		binaryNode("cmp", left, low),
		binaryNode("cmp", left, high),
	)
	cond.args[0].text = ">="
	cond.args[1].text = "<="
	if negate {
		return unaryNode("not", cond), nil
	}
	return cond, nil
}

func (p *exprParser) parseAdditive() (*exprNode, error) {
	left, err := p.parseMultiplicative()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOp && (p.peek().text == "+" || p.peek().text == "-") {
		op := p.next().text
		right, err := p.parseMultiplicative()
		if err != nil {
			return nil, err
		}
		left = binaryNode("arith", left, right)
		left.text = op
	}
	return left, nil
}

func (p *exprParser) parseMultiplicative() (*exprNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOp && (p.peek().text == "*" || p.peek().text == "/" || p.peek().text == "%") {
		op := p.next().text
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = binaryNode("arith", left, right)
		left.text = op
	}
	return left, nil
}

func (p *exprParser) parseUnary() (*exprNode, error) {
	if p.acceptOp("-") {
		arg, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return unaryNode("neg", arg), nil
	}
	if p.acceptOp("+") {
		return p.parseUnary()
	}
	return p.parsePostfix()
}

func (p *exprParser) parsePostfix() (*exprNode, error) {
	node, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokCast {
		p.next()
		if err := p.skipTypeName(); err != nil {
			return nil, err
		}
	}
	return node, nil
}

var typeContinuationWords = map[string]bool{
	"VARYING": true, "PRECISION": true, "WITH": true, "WITHOUT": true, "TIME": true, "ZONE": true,
}

func (p *exprParser) skipTypeName() error {
	tok := p.peek()
	if tok.kind != tokIdent && tok.kind != tokQuotedIdent {
		return fmt.Errorf("expected type name at position %d, got %q", tok.pos, tok.text)
	}
	p.next()
	for {
		tok = p.peek()
		if tok.kind == tokIdent && typeContinuationWords[strings.ToUpper(tok.text)] {
			p.next()
			continue
		}
		break
	}
	if p.peek().kind == tokLParen {
		p.next()
		depth := 1
		for depth > 0 {
			tok = p.next()
			switch tok.kind {
			case tokLParen:
				depth++
			case tokRParen:
				depth--
			case tokEOF:
				return errors.New("unterminated type modifier")
			}
		}
	}
	for p.peek().kind == tokLBracket {
		p.next()
		if err := p.expectKind(tokRBracket, "]"); err != nil {
			return err
		}
	}
	return nil
}

func (p *exprParser) parsePrimary() (*exprNode, error) {
	tok := p.peek()
	switch tok.kind {
	case tokString:
		p.next()
		return litNode("str", tok.text), nil
	case tokNumber:
		p.next()
		return litNode("num", tok.text), nil
	case tokQuotedIdent:
		p.next()
		return &exprNode{op: "qident", text: tok.text}, nil
	case tokIdent:
		if p.isKeyword("NULL") {
			p.next()
			return litNode("null", ""), nil
		}
		if p.isKeyword("TRUE") || p.isKeyword("FALSE") {
			p.next()
			return litNode("bool", strings.ToLower(tok.text)), nil
		}
		if p.isKeyword("CAST") && p.toks[p.pos+1].kind == tokLParen {
			p.next()
			p.next()
			inner, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			if err := p.expectKeyword("AS"); err != nil {
				return nil, err
			}
			if err := p.skipTypeNameUntilRParen(); err != nil {
				return nil, err
			}
			if err := p.expectKind(tokRParen, ")"); err != nil {
				return nil, err
			}
			return inner, nil
		}
		if p.toks[p.pos+1].kind == tokLParen {
			p.next()
			items, err := p.parseList(tokRParen)
			if err != nil {
				return nil, err
			}
			return &exprNode{op: "call", text: tok.text, args: items}, nil
		}
		p.next()
		return &exprNode{op: "ident", text: tok.text}, nil
	case tokLParen:
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if err := p.expectKind(tokRParen, ")"); err != nil {
			return nil, err
		}
		return inner, nil
	default:
		return nil, fmt.Errorf("unexpected token %q at position %d", tok.text, tok.pos)
	}
}

func (p *exprParser) skipTypeNameUntilRParen() error {
	tok := p.peek()
	if tok.kind != tokIdent && tok.kind != tokQuotedIdent {
		return fmt.Errorf("expected type name at position %d, got %q", tok.pos, tok.text)
	}
	p.next()
	for {
		tok = p.peek()
		if tok.kind == tokIdent && typeContinuationWords[strings.ToUpper(tok.text)] {
			p.next()
			continue
		}
		break
	}
	if p.peek().kind == tokLParen {
		depth := 0
		for {
			t := p.next()
			if t.kind == tokEOF {
				return errors.New("unterminated type modifier")
			}
			if t.kind == tokLParen {
				depth++
			} else if t.kind == tokRParen {
				depth--
				if depth == 0 {
					break
				}
			}
		}
	}
	return nil
}

func (p *exprParser) parseList(closeKind exprTokKind) ([]*exprNode, error) {
	if closeKind == tokRParen {
		if err := p.expectKind(tokLParen, "("); err != nil {
			return nil, err
		}
	} else {
		if err := p.expectKind(tokLBracket, "["); err != nil {
			return nil, err
		}
	}
	var items []*exprNode
	if p.peek().kind == closeKind {
		p.next()
		return items, nil
	}
	for {
		item, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		if err := p.expectKind(closeKind, "closing delimiter"); err != nil {
			return nil, err
		}
		return items, nil
	}
}
