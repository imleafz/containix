package htmxresp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
)

var (
	fragmentTagPatt   = regexp.MustCompile(`(?i)<\s*(?:!doctype|html|head|body|script|style)\b`)
	unsafeCursorChars = regexp.MustCompile(`[\r\n:]`)
)

// AssertHTMLSafe 以引号感知的方式扫描标签属性：拒绝真实的 style、on*、hx-on*
// 属性与 js:/javascript: URL；已转义的用户输入（如 value="&lt;img ... onerror="）
// 属于属性值文本而非内联处理器，不误报。白标 token 的 nonce <style> 块由 layout 单独允许。
func AssertHTMLSafe(doc []byte) error {
	for i := 0; i < len(doc); {
		if doc[i] != '<' {
			i++
			continue
		}
		j := i + 1
		if j < len(doc) && doc[j] == '/' {
			j++
		}
		for j < len(doc) && isTagNameByte(doc[j]) {
			j++
		}
		for j < len(doc) {
			for j < len(doc) && isHTMLSpace(doc[j]) {
				j++
			}
			if j >= len(doc) {
				break
			}
			if doc[j] == '>' {
				j++
				break
			}
			if doc[j] == '/' {
				j++
				continue
			}
			attrStart := j
			for j < len(doc) && !isHTMLSpace(doc[j]) && doc[j] != '=' && doc[j] != '>' && doc[j] != '/' {
				j++
			}
			attr := strings.ToLower(string(doc[attrStart:j]))
			k := j
			for k < len(doc) && isHTMLSpace(doc[k]) {
				k++
			}
			val := ""
			if k < len(doc) && doc[k] == '=' {
				k++
				for k < len(doc) && isHTMLSpace(doc[k]) {
					k++
				}
				if k < len(doc) && (doc[k] == '"' || doc[k] == '\'') {
					quote := doc[k]
					k++
					start := k
					for k < len(doc) && doc[k] != quote {
						k++
					}
					val = string(doc[start:k])
					if k < len(doc) {
						k++
					}
				} else {
					start := k
					for k < len(doc) && !isHTMLSpace(doc[k]) && doc[k] != '>' {
						k++
					}
					val = string(doc[start:k])
				}
			}
			if isForbiddenAttr(attr, val) {
				return fmt.Errorf("%w: forbidden inline style/script/url construct", ErrFragmentUnsafe)
			}
			j = k
		}
		i = max(j, i+1)
	}
	return nil
}

func isTagNameByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
		b == '!' || b == '-' || b == ':' || b == '_'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func isForbiddenAttr(attr, val string) bool {
	if attr == "style" || strings.HasPrefix(attr, "on") || attr == "hx-on" || strings.HasPrefix(attr, "hx-on:") {
		return true
	}
	if isURLAttr(attr) {
		return isDangerousURL(val)
	}
	return false
}

func isURLAttr(attr string) bool {
	switch attr {
	case "href", "src", "action", "formaction", "base", "hx-get", "hx-post", "hx-put", "hx-patch", "hx-delete", "hx-query", "hx-action":
		return true
	}
	// 带命名空间前缀的 URL 属性（如 xlink:href、xml:base）同样递归校验。
	if idx := strings.IndexByte(attr, ':'); idx > 0 && idx < len(attr)-1 {
		return isURLAttr(attr[idx+1:])
	}
	return false
}

// isDangerousURL 按浏览器 URL scheme 解析语义做一次 HTML 实体解码并剔除
// ASCII 控制字符/空白后判定危险 scheme；拒绝 javascript:/js:/vbscript:/data:/file:/blob:，
// 允许常规 http/https/相对路径与 #anchor。
func isDangerousURL(raw string) bool {
	decoded := html.UnescapeString(raw)
	cleaned := strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return unicode.ToLower(r)
	}, decoded)
	for _, scheme := range []string{"javascript:", "js:", "vbscript:", "data:", "file:", "blob:"} {
		if strings.HasPrefix(cleaned, scheme) {
			return true
		}
	}
	return false
}

// AssertFragmentSafe 额外要求片段不含文档壳、<script> 或 <style>（Web UI 工程规范 §2.2）。
func AssertFragmentSafe(html []byte) error {
	if err := AssertHTMLSafe(html); err != nil {
		return err
	}
	if fragmentTagPatt.Match(html) {
		return fmt.Errorf("%w: document shell or script/style in fragment", ErrFragmentUnsafe)
	}
	return nil
}

func hasDocumentShell(html []byte) bool {
	head := bytes.ToLower(html[:min(len(html), 512)])
	return bytes.Contains(head, []byte("<!doctype")) || bytes.Contains(head, []byte("<html"))
}

// SSEResetData 对应 ADR 0010/NF-05 的 reset 命名事件数据。
type SSEResetData struct {
	Reason         string `json:"reason"`
	OldestRetained string `json:"oldest_retained,omitempty"`
	Latest         string `json:"latest,omitempty"`
}

// WriteSSEHTMLPartial 是 htmx HTML 片段 SSE 帧的骨架（完整连接/游标由 #82/#151 实现）：
// 先将片段渲染到受限缓冲，检查大小与安全约束，成功后再以 id:/data: 行写出；
// 超限或非法时不写任何截断 HTML，调用方可发送 reset 要求权威快照恢复。
func WriteSSEHTMLPartial(w http.ResponseWriter, cursor string, ctx context.Context, c templ.Component) error {
	if cursor == "" || unsafeCursorChars.MatchString(cursor) {
		return errors.New("htmxresp: invalid sse cursor")
	}
	var buf bytes.Buffer
	if err := c.Render(ctx, &buf); err != nil {
		return err
	}
	if buf.Len() > MaxSSEFragmentBytes {
		return fmt.Errorf("htmxresp: sse fragment exceeds %d bytes", MaxSSEFragmentBytes)
	}
	if err := AssertFragmentSafe(buf.Bytes()); err != nil {
		return err
	}
	w.Header().Set("Content-Type", ContentTypeSSE)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.Header().Set("Vary", Vary("Accept"))
	w.Header().Set("X-Accel-Buffering", "no")
	if _, err := fmt.Fprintf(w, "id: %s\n", cursor); err != nil {
		return err
	}
	scanner := bufio.NewScanner(bytes.NewReader(buf.Bytes()))
	scanner.Buffer(make([]byte, 4096), MaxSSEFragmentBytes)
	for scanner.Scan() {
		if _, err := fmt.Fprintf(w, "data: %s\n", scanner.Text()); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	_, err := w.Write([]byte("\n"))
	return err
}

// WriteSSEReset 写出命名事件 reset（不触发 htmx 交换，由客户端小助手处理）。
func WriteSSEReset(w http.ResponseWriter, cursor string, data SSEResetData) error {
	if cursor == "" || unsafeCursorChars.MatchString(cursor) {
		return errors.New("htmxresp: invalid sse cursor")
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", ContentTypeSSE)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.Header().Set("Vary", Vary("Accept"))
	_, err = fmt.Fprintf(w, "id: %s\nevent: reset\ndata: %s\n\n", cursor, strings.TrimSpace(string(payload)))
	return err
}
