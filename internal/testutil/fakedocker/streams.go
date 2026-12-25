package fakedocker

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ---------------- events ----------------

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	q := r.URL.Query()
	filters, err := parseFilters(q.Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var (
		sinceSet bool
		since    time.Time
		untilSet bool
		until    time.Time
	)
	now := s.now()
	if q.Has("since") && strings.TrimSpace(q.Get("since")) != "" {
		sinceSet = true
		since, err = parseDockerTime(q.Get("since"), now, true)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since: "+err.Error())
			return
		}
	}
	if q.Has("until") && strings.TrimSpace(q.Get("until")) != "" {
		untilSet = true
		until, err = parseDockerTime(q.Get("until"), now, false)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid until: "+err.Error())
			return
		}
	}

	sub := &eventSub{events: make(chan Event, 256), done: make(chan struct{})}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "daemon is shutting down")
		return
	}
	s.eventSubs[sub] = struct{}{}
	var replay []Event
	if sinceSet {
		for _, ev := range s.eventHistory {
			if !eventTime(ev).Before(since) {
				replay = append(replay, ev)
			}
		}
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.eventSubs, sub)
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	flush()

	send := func(ev Event) bool {
		if !eventMatchesFilters(ev, filters) {
			return true
		}
		if untilSet && eventTime(ev).After(until) {
			return false
		}
		data, err := json.Marshal(ev)
		if err != nil {
			return false
		}
		data = append(data, '\n')
		if _, err := w.Write(data); err != nil {
			return false
		}
		flush()
		return true
	}
	for _, ev := range replay {
		if !send(ev) {
			return
		}
	}
	var (
		untilC    <-chan time.Time
		untilTick <-chan time.Time
	)
	if untilSet {
		if d := until.Sub(s.now()); d <= 0 {
			return
		} else if d < 24*time.Hour {
			timer := time.NewTimer(d)
			defer timer.Stop()
			untilC = timer.C
		}
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		untilTick = ticker.C
	}
	for {
		select {
		case ev := <-sub.events:
			if !send(ev) {
				return
			}
		case <-r.Context().Done():
			return
		case <-sub.done:
			return
		case <-s.closeCh:
			return
		case <-untilC:
			return
		case <-untilTick:
			// 使用注入时钟判断 until（test 可推进 fake clock 立即结束流）。
			if !s.now().Before(until) {
				return
			}
		}
	}
}

func parseDockerTime(raw string, now time.Time, since bool) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(n, 0).UTC(), nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	if d, err := time.ParseDuration(raw); err == nil {
		if since {
			return now.Add(-d), nil
		}
		return now.Add(d), nil
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp %q", raw)
}

func eventTime(ev Event) time.Time {
	if ev.TimeNano != 0 {
		return time.Unix(0, ev.TimeNano).UTC()
	}
	return time.Unix(ev.Time, 0).UTC()
}

func eventMatchesFilters(ev Event, filters map[string][]string) bool {
	return matchFilters(filters, func(key, value string) bool {
		switch key {
		case "type":
			return ev.Type == value
		case "event", "action":
			return ev.Action == value || strings.HasPrefix(ev.Action, value)
		case "scope":
			return ev.Scope == value
		case "container", "image", "network", "volume":
			if ev.Type != key {
				return false
			}
			name := ev.Actor.Attributes["name"]
			if ev.Actor.ID == value || name == value || strings.HasPrefix(ev.Actor.ID, value) {
				return true
			}
			if key == "container" {
				return name == strings.TrimPrefix(value, "/")
			}
			return false
		default:
			return false
		}
	})
}

// ---------------- exec ----------------

func (s *Server) handleExecCreate(w http.ResponseWriter, r *http.Request, ref string) {
	var cfg execConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	if !c.Running {
		writeError(w, http.StatusConflict, fmt.Sprintf("Container %s is not running", c.ID))
		return
	}
	id := s.nextHexLocked("exec")
	s.execs[id] = &execState{id: id, containerID: c.ID, cfg: cfg}
	writeJSON(w, http.StatusCreated, map[string]any{"Id": id})
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	parts, ok := splitAfter(r.URL.Path, "/exec")
	if !ok || len(parts) != 2 {
		writeError(w, http.StatusNotFound, "page not found")
		return
	}
	id, action := parts[0], parts[1]
	switch action {
	case "json":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleExecInspect(w, r, id)
	case "start":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleExecStart(w, r, id)
	case "resize":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.mu.Lock()
		_, exists := s.execs[id]
		s.mu.Unlock()
		if !exists {
			writeError(w, http.StatusNotFound, "No such exec instance: "+id)
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		writeError(w, http.StatusNotFound, "page not found")
	}
}

func (s *Server) handleExecInspect(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	ex, ok := s.execs[id]
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such exec instance: "+id)
		return
	}
	c := s.containers[ex.containerID]
	running := ex.started && c != nil && c.Running
	cfg := ex.cfg
	exitCode := ex.exitCode
	containerID := ex.containerID
	s.mu.Unlock()
	entrypoint := ""
	var args []string
	if len(cfg.Cmd) > 0 {
		entrypoint = cfg.Cmd[0]
		args = cfg.Cmd[1:]
	}
	pid := 0
	if running {
		pid = 4243
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ID":       id,
		"Running":  running,
		"ExitCode": exitCode,
		"ProcessConfig": map[string]any{
			"privileged": cfg.Privileged,
			"user":       cfg.User,
			"tty":        cfg.Tty,
			"entrypoint": entrypoint,
			"arguments":  args,
		},
		"OpenStdin":   cfg.AttachStdin,
		"OpenStdout":  cfg.AttachStdout,
		"OpenStderr":  cfg.AttachStderr,
		"ContainerID": containerID,
		"Pid":         pid,
	})
}

type execStartRequest struct {
	Detach bool `json:"Detach"`
	Tty    bool `json:"Tty"`
}

func (s *Server) handleExecStart(w http.ResponseWriter, r *http.Request, id string) {
	var req execStartRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	s.mu.Lock()
	ex, ok := s.execs[id]
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such exec instance: "+id)
		return
	}
	c := s.containers[ex.containerID]
	if c == nil || !c.Running {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, fmt.Sprintf("Container %s is not running", ex.containerID))
		return
	}
	tty := ex.cfg.Tty || req.Tty
	ex.started = true
	echo := s.execEcho
	greeting := append([]byte(nil), s.execGreeting...)
	s.mu.Unlock()

	if req.Detach {
		w.WriteHeader(http.StatusOK)
		return
	}
	spec := streamSpec{tty: tty, greeting: greeting, echo: echo, echoStream: 1}
	if s.serveHijack(w, r, spec) {
		return
	}
	// 非升级请求：返回流式响应并输出 greeting（不阻塞等待 stdin）。
	ct := "application/vnd.docker.multiplexed-stream"
	if tty {
		ct = "application/vnd.docker.raw-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	if len(greeting) > 0 {
		_ = writeStreamFrame(w, tty, 1, greeting)
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

// ---------------- attach / hijack ----------------

func (s *Server) handleContainerAttach(w http.ResponseWriter, r *http.Request, ref string) {
	s.mu.Lock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	tty := c.Tty
	logs := append([]LogLine(nil), c.Logs...)
	echo := s.execEcho
	s.mu.Unlock()

	includeLogs := queryBool(r, "logs", false)
	if includeLogs {
		filtered := make([]LogLine, 0, len(logs))
		includeStdout := !r.URL.Query().Has("stdout") || queryBool(r, "stdout", true)
		includeStderr := !r.URL.Query().Has("stderr") || queryBool(r, "stderr", true)
		for _, line := range logs {
			stream := line.Stream
			if stream != 2 {
				stream = 1
			}
			if (stream == 1 && !includeStdout) || (stream == 2 && !includeStderr) {
				continue
			}
			filtered = append(filtered, line)
		}
		logs = filtered
	} else {
		logs = nil
	}

	spec := streamSpec{tty: tty, logs: logs, echo: echo, echoStream: 1}
	if s.serveHijack(w, r, spec) {
		return
	}
	// 非升级请求：返回 200 与已请求日志（framed），不阻塞。
	ct := "application/vnd.docker.multiplexed-stream"
	if tty {
		ct = "application/vnd.docker.raw-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	for _, line := range logs {
		_ = writeStreamFrame(w, tty, line.Stream, []byte(line.Text))
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

type streamSpec struct {
	tty        bool
	greeting   []byte
	logs       []LogLine
	echo       bool
	echoStream int
}

func isUpgradeRequest(r *http.Request) bool {
	if !headerContainsToken(r.Header, "Connection", "upgrade") {
		return false
	}
	upgrade := strings.TrimSpace(r.Header.Get("Upgrade"))
	return strings.EqualFold(upgrade, "tcp") || strings.EqualFold(upgrade, "websocket")
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, value := range h.Values(name) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// serveHijack 处理 Docker hijack 升级（101 UPGRADED + 可选 greeting/logs + 回显）。
// 非升级请求返回 false，由调用方按普通 HTTP 响应处理。
func (s *Server) serveHijack(w http.ResponseWriter, r *http.Request, spec streamSpec) bool {
	if !isUpgradeRequest(r) {
		return false
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "hijack not supported")
		return true
	}
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return true
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return true
	}
	s.hijacked[conn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.hijacked, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	contentType := "application/vnd.docker.multiplexed-stream"
	if spec.tty {
		contentType = "application/vnd.docker.raw-stream"
	}
	_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 UPGRADED\r\nContent-Type: %s\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nApi-Version: %s\r\n\r\n", contentType, s.apiVersion)
	stream := spec.echoStream
	if stream == 0 {
		stream = 1
	}
	if len(spec.greeting) > 0 {
		if writeStreamFrame(brw, spec.tty, stream, spec.greeting) != nil {
			return true
		}
	}
	for _, line := range spec.logs {
		if writeStreamFrame(brw, spec.tty, line.Stream, []byte(line.Text)) != nil {
			return true
		}
	}
	if err := brw.Flush(); err != nil {
		return true
	}
	if !spec.echo {
		return true
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := brw.Read(buf)
		if n > 0 {
			if writeStreamFrame(brw, spec.tty, stream, buf[:n]) != nil {
				return true
			}
			if flushErr := brw.Flush(); flushErr != nil {
				return true
			}
		}
		if err != nil {
			return true
		}
	}
}
