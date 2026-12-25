package fakek8s

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func logKey(namespace, pod, container string) string {
	return namespace + "\x00" + pod + "\x00" + container
}

func normalizeLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			out = append(out, line)
			continue
		}
		if !strings.HasSuffix(line, "\n") {
			line += "\n"
		}
		out = append(out, line)
	}
	return out
}

// SetPodLog 替换指定 pod 容器（container 为空表示默认/未命名容器）的当前日志。
// 每个字符串视为一行，缺少尾部换行时自动补齐。
func (s *Server) SetPodLog(namespace, pod, container string, lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := logKey(namespace, pod, container)
	state := s.ensurePodLogLocked(key)
	state.lines = s.makePodLinesLocked(normalizeLines(lines))
	s.notifyLogLocked(key)
}

// AppendPodLog 追加一条 pod 日志并唤醒 follow 流；缺少尾部换行时自动补齐。
func (s *Server) AppendPodLog(namespace, pod, container, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := logKey(namespace, pod, container)
	state := s.ensurePodLogLocked(key)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	state.lines = append(state.lines, podLogLine{text: text, at: s.now().UTC()})
	s.notifyLogLocked(key)
}

// SetPodPreviousLog 设置 previous=true 时返回的日志。
func (s *Server) SetPodPreviousLog(namespace, pod, container string, lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := logKey(namespace, pod, container)
	state := s.ensurePodLogLocked(key)
	state.previous = s.makePodLinesLocked(normalizeLines(lines))
}

func (s *Server) makePodLinesLocked(lines []string) []podLogLine {
	now := s.now().UTC()
	out := make([]podLogLine, len(lines))
	for i, line := range lines {
		out[i] = podLogLine{text: line, at: now}
	}
	return out
}

func (s *Server) ensurePodLogLocked(key string) *podLogState {
	state, ok := s.logs[key]
	if !ok {
		state = &podLogState{}
		s.logs[key] = state
	}
	return state
}

// closedWaitCh 是 Close 后 logWaitLocked 返回的永久已关闭通道，不会写入 logWaiters。
var closedWaitCh = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

func (s *Server) notifyLogLocked(key string) {
	if s.closed {
		return
	}
	if ch, ok := s.logWaiters[key]; ok {
		close(ch)
	}
	s.logWaiters[key] = make(chan struct{})
}

func (s *Server) logWaitLocked(key string) <-chan struct{} {
	if s.closed {
		return closedWaitCh
	}
	ch, ok := s.logWaiters[key]
	if !ok {
		ch = make(chan struct{})
		s.logWaiters[key] = ch
	}
	return ch
}

func (s *Server) podContainersLocked(namespace, pod string) (map[string]any, []string, bool) {
	podDef := s.defs.byKey["|v1|pods"]
	obj := s.objects[objectRef{def: podDef, namespace: namespace, name: pod}]
	if obj == nil {
		return nil, nil, false
	}
	spec, _ := obj["spec"].(map[string]any)
	rawList, _ := spec["containers"].([]any)
	names := make([]string, 0, len(rawList))
	for _, item := range rawList {
		container, _ := item.(map[string]any)
		if name, _ := container["name"].(string); name != "" {
			names = append(names, name)
		}
	}
	return obj, names, true
}

func resolvePodContainer(requested string, names []string) (string, error) {
	if requested != "" {
		if len(names) == 0 {
			return requested, nil
		}
		for _, name := range names {
			if name == requested {
				return requested, nil
			}
		}
		return "", fmt.Errorf("container %s is not valid for pod: choose one of %v", requested, names)
	}
	switch len(names) {
	case 0:
		return "", nil
	case 1:
		return names[0], nil
	default:
		return "", fmt.Errorf("a container name must be specified for pod, choose one of: %v", names)
	}
}

func (s *Server) handlePodLog(w http.ResponseWriter, r *http.Request, namespace, pod string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	q := r.URL.Query()
	s.mu.Lock()
	follow := queryBool(q, "follow", false)
	previous := queryBool(q, "previous", false)
	if follow && !previous && s.closed {
		s.mu.Unlock()
		writeStatusError(w, http.StatusServiceUnavailable, "ServiceUnavailable", "apiserver is shutting down")
		return
	}
	_, names, ok := s.podContainersLocked(namespace, pod)
	if !ok {
		s.mu.Unlock()
		notFound(w, s.defs.byKey["|v1|pods"], pod)
		return
	}
	container, err := resolvePodContainer(q.Get("container"), names)
	if err != nil {
		s.mu.Unlock()
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	key := logKey(namespace, pod, container)
	timestamps := queryBool(q, "timestamps", false)
	tailLines := -1
	if raw := strings.TrimSpace(q.Get("tailLines")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			s.mu.Unlock()
			writeStatusError(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("invalid tailLines %q", raw))
			return
		}
		tailLines = n
	}
	sinceSeconds := -1
	if raw := strings.TrimSpace(q.Get("sinceSeconds")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			s.mu.Unlock()
			writeStatusError(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("invalid sinceSeconds %q", raw))
			return
		}
		sinceSeconds = n
	}
	limitBytes := int64(-1)
	if raw := strings.TrimSpace(q.Get("limitBytes")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			s.mu.Unlock()
			writeStatusError(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("invalid limitBytes %q", raw))
			return
		}
		limitBytes = n
	}
	state := s.logs[key]
	var initial []podLogLine
	startIdx := 0
	if state != nil {
		if previous {
			initial = append([]podLogLine(nil), state.previous...)
		} else {
			initial = append([]podLogLine(nil), state.lines...)
			startIdx = len(state.lines)
		}
	}
	if previous && len(initial) == 0 {
		s.mu.Unlock()
		writeStatusError(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("previous terminated container %q in pod %q not found", container, pod))
		return
	}
	now := s.now()
	s.mu.Unlock()

	if previous {
		follow = false
	}
	if sinceSeconds > 0 {
		cutoff := now.Add(-time.Duration(sinceSeconds) * time.Second)
		filtered := initial[:0]
		for _, line := range initial {
			if !line.at.Before(cutoff) {
				filtered = append(filtered, line)
			}
		}
		initial = filtered
	}
	if tailLines >= 0 && tailLines < len(initial) {
		initial = initial[len(initial)-tailLines:]
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	flush()
	written := int64(0)
	writeLine := func(line podLogLine) bool {
		payload := line.text
		if timestamps {
			ts := line.at
			if ts.IsZero() {
				ts = s.now()
			}
			payload = ts.UTC().Format(time.RFC3339Nano) + " " + payload
		}
		data := []byte(payload)
		if limitBytes >= 0 {
			remaining := limitBytes - written
			if remaining <= 0 {
				return false
			}
			if int64(len(data)) > remaining {
				data = data[:remaining]
			}
		}
		if _, err := w.Write(data); err != nil {
			return false
		}
		written += int64(len(data))
		flush()
		if limitBytes >= 0 && written >= limitBytes {
			return false
		}
		return true
	}
	for _, line := range initial {
		if !writeLine(line) {
			return
		}
	}
	if !follow {
		return
	}
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		cur := s.logs[key]
		if cur == nil {
			s.mu.Unlock()
			return
		}
		next := append([]podLogLine(nil), cur.lines[startIdx:]...)
		startIdx += len(next)
		waitCh := s.logWaitLocked(key)
		s.mu.Unlock()
		limitReached := false
		for _, line := range next {
			if !writeLine(line) {
				limitReached = true
				break
			}
		}
		if limitReached {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-s.closeCh:
			return
		case <-waitCh:
		}
	}
}

// ---------------- pod exec (minimal WebSocket channel protocol) ----------------

func headerHasToken(values []string, token string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func negotiateWSSubprotocol(values []string) (chosen string, offered bool, ok bool) {
	var offeredTokens []string
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			token := strings.TrimSpace(part)
			if token != "" {
				offeredTokens = append(offeredTokens, token)
			}
		}
	}
	if len(offeredTokens) == 0 {
		return "", false, true
	}
	supported := map[string]bool{
		"v5.channel.k8s.io": true,
		"v4.channel.k8s.io": true,
		"channel.k8s.io":    true,
	}
	for _, token := range offeredTokens {
		if supported[token] {
			return token, true, true
		}
	}
	return "", true, false
}

func (s *Server) handlePodExec(w http.ResponseWriter, r *http.Request, namespace, pod string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	s.mu.Lock()
	_, names, ok := s.podContainersLocked(namespace, pod)
	if !ok {
		s.mu.Unlock()
		notFound(w, s.defs.byKey["|v1|pods"], pod)
		return
	}
	if _, err := resolvePodContainer(r.URL.Query().Get("container"), names); err != nil {
		s.mu.Unlock()
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	echo := s.execEcho
	greeting := append([]byte(nil), s.execGreeting...)
	maxMessage := s.execMaxMessage
	s.mu.Unlock()

	if !headerHasToken(r.Header.Values("Connection"), "upgrade") || !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", "Upgrade request required")
		return
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", "missing Sec-WebSocket-Key")
		return
	}
	if version := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")); version != "" && version != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		writeStatusError(w, http.StatusUpgradeRequired, "UpgradeRequired", "unsupported websocket version")
		return
	}
	protocol, _, protoOK := negotiateWSSubprotocol(r.Header.Values("Sec-WebSocket-Protocol"))
	if !protoOK {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", "unsupported websocket subprotocol")
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeStatusError(w, http.StatusInternalServerError, "InternalError", "hijack not supported")
		return
	}
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	s.hijacked[conn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.hijacked, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	sum := sha1.Sum([]byte(wsKey + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	if _, err := fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n", accept); err != nil {
		return
	}
	if protocol != "" {
		if _, err := fmt.Fprintf(brw, "Sec-WebSocket-Protocol: %s\r\n", protocol); err != nil {
			return
		}
	}
	if _, err := io.WriteString(brw, "\r\n"); err != nil {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}
	sendBinary := func(channel byte, data []byte) error {
		payload := make([]byte, 1+len(data))
		payload[0] = channel
		copy(payload[1:], data)
		return writeWSFrame(brw.Writer, 0x2, payload)
	}
	if len(greeting) > 0 {
		if err := sendBinary(1, greeting); err != nil {
			return
		}
	}
	ws := &wsReader{r: brw.Reader, maxMessage: maxMessage}
	for {
		msg, err := ws.ReadMessage()
		if err != nil {
			switch {
			case errors.Is(err, errWSMessageTooLarge):
				_ = writeWSClose(brw.Writer, 1009, "message too big")
			case errors.Is(err, errWSProtocol):
				_ = writeWSClose(brw.Writer, 1002, "protocol error")
			}
			return
		}
		opcode, payload := msg.opcode, msg.payload
		if opcode == 0x8 {
			_ = writeWSClose(brw.Writer, 1000, "")
			return
		}
		if opcode == 0x9 {
			if err := writeWSFrame(brw.Writer, 0xA, payload); err != nil {
				return
			}
			continue
		}
		if opcode == 0xA || opcode == 0x1 {
			continue
		}
		if opcode != 0x2 || len(payload) == 0 {
			continue
		}
		channel := payload[0]
		data := payload[1:]
		if channel != 0 || !echo {
			continue
		}
		if err := sendBinary(1, data); err != nil {
			return
		}
	}
}

type wsMessage struct {
	opcode  byte
	payload []byte
}

var (
	errWSMessageTooLarge = errors.New("websocket message too large")
	errWSProtocol        = errors.New("websocket protocol error")
)

func writeWSClose(w *bufio.Writer, code uint16, reason string) error {
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[:2], code)
	copy(payload[2:], reason)
	return writeWSFrame(w, 0x8, payload)
}

func writeWSFrame(w *bufio.Writer, opcode byte, payload []byte) error {
	header := []byte{0x80 | opcode}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, byte(n))
	case n <= 0xFFFF:
		header = append(header, 126, byte(n>>8), byte(n))
	default:
		header = append(header, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	return w.Flush()
}

// wsReader 跨帧读取 WebSocket 消息：保存未完成分片状态，允许 ping/pong/close 等
// 控制帧在分片之间穿插（控制帧单独返回给调用方，不影响分片缓冲），
// 并对完整消息总长度（含跨分片重组）施加上限。
type wsReader struct {
	r           *bufio.Reader
	maxMessage  int
	fragOpcode  byte
	fragPayload []byte
}

// ReadMessage 返回下一条完整数据消息或一条控制帧（ping/pong/close）。
func (wr *wsReader) ReadMessage() (wsMessage, error) {
	limit := wr.maxMessage
	if limit <= 0 {
		limit = 4 << 20
	}
	for {
		first, err := wr.r.ReadByte()
		if err != nil {
			return wsMessage{}, err
		}
		second, err := wr.r.ReadByte()
		if err != nil {
			return wsMessage{}, err
		}
		fin := first&0x80 != 0
		opcode := first & 0x0F
		masked := second&0x80 != 0
		length := int64(second & 0x7F)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(wr.r, ext[:]); err != nil {
				return wsMessage{}, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(wr.r, ext[:]); err != nil {
				return wsMessage{}, err
			}
			length = int64(binary.BigEndian.Uint64(ext[:]))
		}
		if opcode >= 0x8 {
			// RFC 6455 控制帧仅定义 0x8 close/0x9 ping/0xA pong；0xB-0xF 为保留控制
			// opcode，按协议错误处理（由调用方发送 close 1002）。控制帧必须 FIN 且
			// 负载 ≤125 字节，不套用数据消息上限，可穿插在分片之间并保留分片状态。
			if opcode > 0xA || !fin || length > 125 {
				return wsMessage{}, fmt.Errorf("%w: invalid control frame", errWSProtocol)
			}
		} else if length < 0 || length > int64(limit) {
			return wsMessage{}, errWSMessageTooLarge
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(wr.r, mask[:]); err != nil {
				return wsMessage{}, err
			}
		}
		chunk := make([]byte, length)
		if _, err := io.ReadFull(wr.r, chunk); err != nil {
			return wsMessage{}, err
		}
		if masked {
			for i := range chunk {
				chunk[i] ^= mask[i%4]
			}
		}
		if opcode >= 0x8 {
			// 控制帧可穿插在分片消息之间：保留 fragOpcode/fragPayload，仅返回控制帧。
			return wsMessage{opcode: opcode, payload: chunk}, nil
		}
		switch opcode {
		case 0x0:
			if wr.fragOpcode == 0 {
				return wsMessage{}, fmt.Errorf("%w: unexpected continuation frame", errWSProtocol)
			}
			if len(wr.fragPayload)+len(chunk) > limit {
				return wsMessage{}, errWSMessageTooLarge
			}
			wr.fragPayload = append(wr.fragPayload, chunk...)
			if fin {
				msg := wsMessage{opcode: wr.fragOpcode, payload: wr.fragPayload}
				wr.fragOpcode = 0
				wr.fragPayload = nil
				return msg, nil
			}
		case 0x1, 0x2:
			if wr.fragOpcode != 0 {
				return wsMessage{}, fmt.Errorf("%w: new data frame during fragmented message", errWSProtocol)
			}
			if fin {
				return wsMessage{opcode: opcode, payload: chunk}, nil
			}
			wr.fragOpcode = opcode
			wr.fragPayload = append([]byte(nil), chunk...)
		default:
			return wsMessage{}, fmt.Errorf("%w: unsupported opcode %d", errWSProtocol, opcode)
		}
	}
}
