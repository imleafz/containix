package htmxresp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
)

var (
	styleAttrPattern  = regexp.MustCompile(`(?i)<[^>]*\s+style\s*=`)
	eventAttrPattern  = regexp.MustCompile(`(?i)<[^>]*\s+on[a-z]+\s*=`)
	hxOnAttrPattern   = regexp.MustCompile(`(?i)<[^>]*\s+hx-on(?:[:=]|\s)`)
	jsURLPattern      = regexp.MustCompile(`(?i)<[^>]*(?:href|src|action|hx-get|hx-post|hx-put|hx-patch|hx-delete|hx-query|hx-action)\s*=\s*["']\s*(?:js:|javascript:)`)
	fragmentTagPatt   = regexp.MustCompile(`(?i)<\s*(?:!doctype|html|head|body|script|style)\b`)
	unsafeCursorChars = regexp.MustCompile(`[\r\n:]`)
)

// AssertHTMLSafe 检查页面与片段共有的安全约束（无 style 属性、无 on*/hx-on*、
// 无 js:/javascript: URL）；白标 token 的 nonce <style> 块由 layout 单独允许。
func AssertHTMLSafe(html []byte) error {
	for _, re := range []*regexp.Regexp{styleAttrPattern, eventAttrPattern, hxOnAttrPattern, jsURLPattern} {
		if re.Match(html) {
			return fmt.Errorf("%w: forbidden inline style/script/url construct", ErrFragmentUnsafe)
		}
	}
	return nil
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
