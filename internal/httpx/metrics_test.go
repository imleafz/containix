package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMetricsMiddlewareRecordsLowCardinalityLabels(t *testing.T) {
	logger, _ := newTestLogger(t)
	base := testBaseline(t)
	opts := Options{Logger: logger, Metrics: base, LogSampleRate: 0, Now: func() time.Time { return time.Unix(1700000000, 0) }}
	h := New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := StateFromContext(r.Context())
		st.SetRoute("api.things.get", "/api/v1/things/{id}")
		if base.HTTPInFlight.Value() != 1 {
			t.Errorf("in-flight gauge during handler = %v, want 1", base.HTTPInFlight.Value())
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("abcd"))
	}))
	req := httptest.NewRequest(http.MethodGet, "http://user:pass@example.test/api/v1/things/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10?token=secret&email=user@example.com", nil)
	req.Header.Set("X-Request-Id", "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := base.HTTPRequests.Value("GET", "api.things.get", "201"); got != 1 {
		t.Fatalf("request counter = %v, want 1", got)
	}
	if got := base.HTTPDuration.Count("GET", "api.things.get"); got != 1 {
		t.Fatalf("duration count = %d, want 1", got)
	}
	if got := base.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight gauge after request = %v, want 0", got)
	}
	out := base.Registry.Expose()
	if !strings.Contains(out, `containix_http_requests_total{method="GET",route="api.things.get",status="201"} 1`) {
		t.Fatalf("missing expected labeled sample:\n%s", out)
	}
	if !strings.Contains(out, `containix_http_request_duration_seconds_count{method="GET",route="api.things.get"} 1`) {
		t.Fatalf("missing duration sample:\n%s", out)
	}
	for _, forbidden := range []string{"secret", "user@example.com", "019bf3d0", "things/019", "client_ip", `request_id="`} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("metric exposition leaked high-cardinality/secret value %q:\n%s", forbidden, out)
		}
	}
}

func TestMetricsMiddlewareNormalizesMethodRouteAndExcludesPaths(t *testing.T) {
	logger, _ := newTestLogger(t)
	base := testBaseline(t)
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/bad" {
			StateFromContext(r.Context()).SetRoute(r.URL.Path, "")
		}
		w.WriteHeader(http.StatusOK)
	}))
	cases := []struct {
		method string
		path   string
	}{
		{"BREW", "/api/v1/bad?email=user@example.com"},
		{"GET", "/health"},
		{"GET", "/ready"},
		{"GET", "/metrics"},
		{"GET", "/debug/pprof/"},
		{"GET", "/debug/pprof/heap"},
		{"GET", "/static/app.js"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
	if got := base.HTTPRequests.Value("OTHER", "unmatched", "200"); got != 1 {
		t.Fatalf("normalized method/route counter = %v, want 1", got)
	}
	out := base.Registry.Expose()
	for _, forbidden := range []string{"/api/v1/bad", "user@example.com", `/metrics`, `/health`, `/ready`, "/debug/pprof", "/static/app.js"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("metric exposition must not include excluded/raw path %q:\n%s", forbidden, out)
		}
	}
}

func TestMetricsMiddlewareExemptionAndStreamingState(t *testing.T) {
	logger, _ := newTestLogger(t)
	base := testBaseline(t)
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := StateFromContext(r.Context())
		switch r.URL.Path {
		case "/api/v1/skip":
			st.SetSkipMetrics(true)
			w.WriteHeader(http.StatusOK)
		case "/api/v1/stream":
			st.SetStreaming(true)
			st.SetRoute("api.events.stream", "/api/v1/stream")
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(": ping\n\n"))
		case "/api/v1/switching":
			st.SetRoute("api.ws.connect", "/api/v1/ws")
			w.WriteHeader(http.StatusSwitchingProtocols)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	for _, path := range []string{"/api/v1/skip", "/api/v1/stream", "/api/v1/switching"} {
		req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if got := base.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight gauge leaked: %v", got)
	}
	out := base.Registry.Expose()
	if strings.Contains(out, "containix_http_requests_total{") {
		t.Fatalf("exempt/streaming requests must not be counted:\n%s", out)
	}
}

func TestMetricsMiddlewareRecordsPanicAs500AndNilBaselineSafe(t *testing.T) {
	logger, _ := newTestLogger(t)
	base := testBaseline(t)
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		StateFromContext(r.Context()).SetRoute("api.boom.get", "/api/v1/boom")
		panic("boom")
	}))
	doRequest(h, http.MethodGet, "http://example.test/api/v1/boom", nil, nil)
	if got := base.HTTPRequests.Value("GET", "api.boom.get", "500"); got != 1 {
		t.Fatalf("panic status counter = %v, want 1", got)
	}
	if got := base.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight gauge leaked after panic: %v", got)
	}
	// nil Metrics 安全。
	nilMetrics := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if rec := doRequest(nilMetrics, http.MethodGet, "http://example.test/api/v1/x", nil, nil); rec.Code != 200 {
		t.Fatalf("nil metrics status = %d", rec.Code)
	}
}

func TestMetricsStreamingHandlerReleasesInFlightWhileBlocked(t *testing.T) {
	logger, _ := newTestLogger(t)
	base := testBaseline(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := StateFromContext(r.Context())
		st.SetRoute("api.events.stream", "/api/v1/events/stream")
		if got := base.HTTPInFlight.Value(); got != 1 {
			t.Errorf("in-flight before SetStreaming = %v, want 1", got)
		}
		st.SetStreaming(true)
		if got := base.HTTPInFlight.Value(); got != 0 {
			t.Errorf("in-flight immediately after SetStreaming = %v, want 0", got)
		}
		close(entered)
		<-release
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(": ping\n\n"))
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/events/stream", nil)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}()
	<-entered
	// 流式 handler 阻塞期间在途 gauge 必须为 0。
	if got := base.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight during blocked streaming handler = %v, want 0", got)
	}
	close(release)
	<-done
	if got := base.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight after streaming handler = %v, want 0", got)
	}
	out := base.Registry.Expose()
	if strings.Contains(out, "containix_http_requests_total{") {
		t.Fatalf("streaming request must not be counted:\n%s", out)
	}
	if strings.Contains(out, `containix_http_request_duration_seconds_count{method="GET",route="api.events.stream"}`) {
		t.Fatalf("streaming request duration must not be recorded:\n%s", out)
	}
}

func TestMetricsSetSkipMetricsReleasesInFlightAndSkips(t *testing.T) {
	logger, _ := newTestLogger(t)
	base := testBaseline(t)
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := StateFromContext(r.Context())
		st.SetSkipMetrics(true)
		if got := base.HTTPInFlight.Value(); got != 0 {
			t.Errorf("in-flight after SetSkipMetrics = %v, want 0", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	doRequest(h, http.MethodGet, "http://example.test/api/v1/skip", nil, nil)
	if got := base.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight leaked: %v", got)
	}
	if strings.Contains(base.Registry.Expose(), "containix_http_requests_total{") {
		t.Fatalf("skip-metrics request counted:\n%s", base.Registry.Expose())
	}
}
