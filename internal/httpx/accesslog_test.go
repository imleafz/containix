package httpx

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAccessLogFieldsRedactionAndUTC(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	opts := Options{
		Logger:         logger,
		Metrics:        base,
		LogSampleRate:  1.0,
		TrustedProxies: mustCIDR(t, "10.0.0.0/8"),
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := StateFromContext(r.Context())
		st.SetRoute("api.things.get", "/api/v1/things/{id}")
		st.SetOutcome("success")
		st.SetErrorCode("")
		st.SetActor("user", "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10")
		st.SetModule("modules.image_scan")
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	h := New(opts).Wrap(handler)
	rawPath := "http://direct.example/api/v1/things/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99?token=topsecret&code=abc123&email=user@example.com"
	req, _ := http.NewRequest(http.MethodPost, rawPath, strings.NewReader(`{"password":"pa55word","note":"body-secret"}`))
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.77")
	req.Header.Set("Authorization", "Bearer cnx_0123456789abcdef0123456789abcdef0123456789")
	req.Header.Set("Cookie", "__Host-containix_session=session-secret")
	req.Header.Set("User-Agent", "agent/1.0 (user@example.com)\r\nInjected: evil\t"+strings.Repeat("x", 600))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("handler response = %d %q", rec.Code, rec.Body.String())
	}

	logs := buf.String()
	for _, forbidden := range []string{
		"topsecret", "abc123", "user@example.com", "pa55word", "body-secret", "session-secret",
		"Bearer", "cnx_0123456789", "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99", rawPath,
	} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("log leaked forbidden value %q: %s", forbidden, logs)
		}
	}
	lines := parseJSONLines(t, logs)
	if len(lines) != 1 {
		t.Fatalf("expected one access log line, got %d: %s", len(lines), logs)
	}
	entry := lines[0]
	if entry["event"] != "http.request" || entry["level"] != "INFO" || entry["msg"] == "" {
		t.Fatalf("unexpected event fields: %#v", entry)
	}
	requestID := rec.Header().Get(RequestIDHeader)
	if entry["request_id"] != requestID {
		t.Fatalf("request_id = %v, want %s", entry["request_id"], requestID)
	}
	if entry["method"] != "POST" || entry["route_id"] != "api.things.get" || entry["path"] != "/api/v1/things/{id}" {
		t.Fatalf("method/route fields = %#v", entry)
	}
	if int(entry["status"].(float64)) != 200 || entry["outcome"] != "success" {
		t.Fatalf("status/outcome = %#v", entry)
	}
	if int64(entry["bytes"].(float64)) != int64(len(`{"ok":true}`)) {
		t.Fatalf("bytes = %v", entry["bytes"])
	}
	if _, ok := entry["duration_ms"].(float64); !ok {
		t.Fatalf("duration_ms missing/non-numeric: %#v", entry)
	}
	if entry["client_ip"] != "203.0.113.77" {
		t.Fatalf("client_ip = %v", entry["client_ip"])
	}
	if entry["actor_type"] != "user" || entry["actor_id"] != "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10" || entry["module"] != "modules.image_scan" {
		t.Fatalf("reserved actor/module fields missing: %#v", entry)
	}
	ua, _ := entry["user_agent"].(string)
	if len(ua) > DefaultMaxFieldBytes {
		t.Fatalf("user_agent length %d exceeds limit", len(ua))
	}
	if strings.ContainsAny(ua, "\r\n\t") || strings.Contains(ua, "user@example.com") || !strings.Contains(ua, "Injected: evil") {
		t.Fatalf("user_agent not sanitized: %q", ua)
	}
	ts, _ := entry["time"].(string)
	if !strings.HasSuffix(ts, "Z") {
		t.Fatalf("log time not UTC RFC3339: %q", ts)
	}
	if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
		t.Fatalf("invalid log timestamp %q: %v", ts, err)
	}
	if _, ok := entry["request_body"]; ok {
		t.Fatal("request body field must not be logged")
	}
	// 本身是合法 JSON 行。
	var compact map[string]any
	if err := json.Unmarshal([]byte(strings.SplitN(strings.TrimSpace(logs), "\n", 2)[0]), &compact); err != nil {
		t.Fatal(err)
	}
}

func TestAccessLogSamplingOnlyRoutineSuccess(t *testing.T) {
	// 采样函数确定性。
	for _, id := range []string{"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10", "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11"} {
		a := sampleAccessLog(0.5, id)
		b := sampleAccessLog(0.5, id)
		if a != b {
			t.Fatal("sampling must be deterministic by request_id")
		}
	}
	if !sampleAccessLog(1, "x") || sampleAccessLog(0, "x") {
		t.Fatal("sample rate bounds wrong")
	}

	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fail":
			if st := StateFromContext(r.Context()); st != nil {
				st.SetOutcome("denied")
				st.SetErrorCode("FORBIDDEN")
				st.MarkNonRoutine()
			}
			w.WriteHeader(http.StatusForbidden)
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/ok":
			w.WriteHeader(http.StatusOK)
		}
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/ok", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("ok status = %d", rec.Code)
	}
	if buf.String() != "" {
		t.Fatalf("rate=0 must suppress routine success log: %s", buf.String())
	}
	doRequest(h, http.MethodGet, "http://example.test/fail", nil, nil)
	doRequest(h, http.MethodGet, "http://example.test/error", nil, nil)
	lines := parseJSONLines(t, buf.String())
	if len(lines) != 2 {
		t.Fatalf("expected 2 unsampled failure logs, got %d: %s", len(lines), buf.String())
	}
	if lines[0]["level"] != "WARN" || lines[1]["level"] != "ERROR" {
		t.Fatalf("unexpected failure log levels: %#v", lines)
	}
	if lines[0]["error_code"] != "FORBIDDEN" || lines[0]["outcome"] != "denied" {
		t.Fatalf("state error fields missing: %#v", lines[0])
	}
}

func TestAccessLogProbeSuccessQuietFailuresLogged(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 1}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" && r.URL.Query().Get("fail") == "1" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/ready" && r.URL.Query().Get("fail") == "1" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/metrics" && r.URL.Query().Get("fail") == "1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	for _, path := range []string{"/health", "/ready", "/metrics", "/debug/pprof/", "/static/app.js"} {
		doRequest(h, http.MethodGet, "http://example.test"+path, nil, nil)
	}
	if buf.String() != "" {
		t.Fatalf("probe/static success must not emit routine access log: %s", buf.String())
	}
	for _, path := range []string{"/health?fail=1", "/ready?fail=1", "/metrics?fail=1"} {
		doRequest(h, http.MethodGet, "http://example.test"+path, nil, nil)
	}
	lines := parseJSONLines(t, buf.String())
	if len(lines) != 3 {
		t.Fatalf("expected 3 probe failure logs, got %d: %s", len(lines), buf.String())
	}
	for _, line := range lines {
		if line["level"] != "WARN" && line["level"] != "ERROR" {
			t.Fatalf("probe failure must be WARN/ERROR: %#v", line)
		}
	}
}

func TestAccessLogSlowRequestWarnsUnsampled(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0, SlowRequestThreshold: 2 * time.Millisecond}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(8 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	doRequest(h, http.MethodGet, "http://example.test/api/v1/slow", nil, nil)
	lines := parseJSONLines(t, buf.String())
	if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["slow"] != true {
		t.Fatalf("expected unsampled slow WARN log, got %#v", lines)
	}
}

func TestAccessLogStateSkipAndErrorCodeForcesUnsampled(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 1}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/skip" {
			StateFromContext(r.Context()).SetSkipAccessLog(true)
		}
		if r.URL.Path == "/code" {
			StateFromContext(r.Context()).SetErrorCode("SOME_CODE")
		}
		w.WriteHeader(http.StatusOK)
	}))
	doRequest(h, http.MethodGet, "http://example.test/skip", nil, nil)
	if buf.String() != "" {
		t.Fatalf("explicit skip should suppress log: %s", buf.String())
	}
	doRequest(h, http.MethodGet, "http://example.test/code", nil, nil)
	lines := parseJSONLines(t, buf.String())
	if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["error_code"] != "SOME_CODE" {
		t.Fatalf("error_code on successful status must log WARN unsampled: %#v", lines)
	}
}

func TestAccessLogRouteFallbackNeverLogsRawPath(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 1}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 模拟误用：路由 ID 填入类似原始路径的非法值
		StateFromContext(r.Context()).SetRoute("/raw/path/123", "/raw/path/{id}")
		w.WriteHeader(http.StatusOK)
	}))
	doRequest(h, http.MethodGet, "http://example.test/raw/path/123?secret=xyz", nil, nil)
	logs := buf.String()
	if strings.Contains(logs, "/raw/path/123") || strings.Contains(logs, "secret=xyz") {
		t.Fatalf("raw path/query leaked into log: %s", logs)
	}
	lines := parseJSONLines(t, logs)
	if lines[0]["route_id"] != "unmatched" || lines[0]["path"] != "/raw/path/{id}" {
		t.Fatalf("unexpected route fields: %#v", lines[0])
	}
}

func TestAccessLogRateHalfIsStable(t *testing.T) {
	// 构造足够多的不同 request_id 验证采样既有记录也有跳过且与 sampleAccessLog 一致。
	rawCount := 0
	for i := 0; i < 40; i++ {
		id := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a" + strconv.Itoa(10+i)
		if sampleAccessLog(0.5, id) {
			rawCount++
		}
	}
	if rawCount == 0 || rawCount == 40 {
		t.Fatalf("unexpected deterministic sampling distribution: %d/40", rawCount)
	}
}

func TestAccessLogOutcomeSanitizedAndBounded(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 1}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := StateFromContext(r.Context())
		st.SetOutcome("denied\r\n email user@example.com token cnx_0123456789abcdef0123456789abcdef0123456789 " + strings.Repeat("x", 200))
		w.WriteHeader(http.StatusForbidden)
	}))
	doRequest(h, http.MethodGet, "http://example.test/api/v1/denied", nil, nil)
	lines := parseJSONLines(t, buf.String())
	if len(lines) != 1 {
		t.Fatalf("expected one log line, got %#v", lines)
	}
	outcome, _ := lines[0]["outcome"].(string)
	if len(outcome) > 64 {
		t.Fatalf("outcome length = %d, want <=64: %q", len(outcome), outcome)
	}
	for _, bad := range []string{"\r", "\n", "\t", "user@example.com", "cnx_0123456789"} {
		if strings.Contains(outcome, bad) {
			t.Fatalf("outcome contains %q: %q", bad, outcome)
		}
	}
	if lines[0]["level"] != "WARN" {
		t.Fatalf("level = %v, want WARN", lines[0]["level"])
	}
}
