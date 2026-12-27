package metrics

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func TestMetricNameAndLabelValidation(t *testing.T) {
	for _, name := range []string{"containix_http_requests_total", "a:b_c", "A1"} {
		if !ValidMetricName(name) {
			t.Errorf("expected valid metric name %q", name)
		}
	}
	for _, name := range []string{"", "1abc", "has-dash", "has space", "has\nnewline"} {
		if ValidMetricName(name) {
			t.Errorf("expected invalid metric name %q", name)
		}
	}
	for _, label := range []string{"method", "route", "_x1"} {
		if !ValidLabelName(label) {
			t.Errorf("expected valid label name %q", label)
		}
	}
	for _, label := range []string{"", "1abc", "bad-label", "__reserved"} {
		if ValidLabelName(label) {
			t.Errorf("expected invalid label name %q", label)
		}
	}
}

func TestExpositionFormatAndValues(t *testing.T) {
	reg := NewRegistry()
	counter := NewCounter("containix_test_total", "Test counter.")
	cv := NewCounterVec("containix_test_vec_total", "Test counter vec.", []string{"method", "route"})
	gauge := NewGauge("containix_test_gauge", "Test gauge.")
	gv := NewGaugeVec("containix_test_gauge_vec", "Test gauge vec.", []string{"kind"})
	hist := NewHistogramVec("containix_test_duration_seconds", "Test histogram.", []string{"route"}, []float64{0.1, 0.5, 1})
	for _, f := range []family{counter, cv, gauge, gv, hist} {
		if err := reg.Register(f); err != nil {
			t.Fatalf("register: %v", err)
		}
	}
	if err := reg.Register(NewCounter("containix_test_total", "Duplicate.")); err == nil {
		t.Fatal("expected duplicate metric registration error")
	}
	if err := reg.Register(nil); err == nil {
		t.Fatal("expected nil metric registration error")
	}

	counter.Inc()
	counter.Add(2)
	counter.Add(-1) // 忽略负值
	cv.Inc("GET", "api.version.get")
	cv.Inc("GET", "api.version.get")
	cv.Add([]string{"POST", "api.thing.create"}, 3)
	cv.Ensure("DELETE", "unmatched")
	gauge.Set(7)
	gauge.Dec()
	gv.Set(2, "a")
	gv.Inc("b")
	gv.Add([]string{"a"}, -1)
	hist.Observe([]string{"api.version.get"}, 0.05)
	hist.Observe([]string{"api.version.get"}, 0.5)
	hist.Observe([]string{"api.version.get"}, 2)
	hist.Ensure("ready")

	var buf bytes.Buffer
	if err := reg.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	out := buf.String()
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("exposition must end with newline: %q", out)
	}
	if strings.Contains(out, "# EOF") {
		t.Fatal("must not emit OpenMetrics # EOF")
	}
	for _, want := range []string{
		"# HELP containix_test_total Test counter.\n# TYPE containix_test_total counter\ncontainix_test_total 3\n",
		"# TYPE containix_test_vec_total counter\n",
		"containix_test_vec_total{method=\"DELETE\",route=\"unmatched\"} 0\n",
		"containix_test_vec_total{method=\"GET\",route=\"api.version.get\"} 2\n",
		"containix_test_vec_total{method=\"POST\",route=\"api.thing.create\"} 3\n",
		"# TYPE containix_test_gauge gauge\ncontainix_test_gauge 6\n",
		"containix_test_gauge_vec{kind=\"a\"} 1\n",
		"containix_test_gauge_vec{kind=\"b\"} 1\n",
		"# TYPE containix_test_duration_seconds histogram\n",
		"containix_test_duration_seconds_bucket{route=\"api.version.get\",le=\"0.1\"} 1\n",
		"containix_test_duration_seconds_bucket{route=\"api.version.get\",le=\"0.5\"} 2\n",
		"containix_test_duration_seconds_bucket{route=\"api.version.get\",le=\"1\"} 2\n",
		"containix_test_duration_seconds_bucket{route=\"api.version.get\",le=\"+Inf\"} 3\n",
		"containix_test_duration_seconds_sum{route=\"api.version.get\"} 2.55\n",
		"containix_test_duration_seconds_count{route=\"api.version.get\"} 3\n",
		"containix_test_duration_seconds_bucket{route=\"ready\",le=\"1\"} 0\n",
		"containix_test_duration_seconds_count{route=\"ready\"} 0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing exposition fragment:\n%s\nin:\n%s", want, out)
		}
	}
	// 家族按名称排序。
	if strings.Index(out, "containix_test_duration_seconds") > strings.Index(out, "containix_test_vec_total") ||
		strings.Index(out, "containix_test_gauge") > strings.Index(out, "containix_test_gauge_vec") {
		t.Errorf("families not sorted by name:\n%s", out)
	}
	if strings.Contains(out, "summary") {
		t.Fatal("must not emit summaries")
	}
	// 无显式时间戳列。
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Errorf("sample line must have exactly name+value (no timestamp): %q", line)
		}
	}
}

func TestLabelValueEscaping(t *testing.T) {
	cv := NewCounterVec("containix_escape_total", "Escape test.", []string{"v"})
	cv.Inc("a\\b\"c\nd")
	out := NewRegistry()
	_ = out.Register(cv)
	got := out.Expose()
	want := `containix_escape_total{v="a\\b\"c\nd"} 1`
	if !strings.Contains(got, want) {
		t.Fatalf("expected escaped label %q in:\n%s", want, got)
	}
}

func TestBaselineFamiliesAndZeroInitialization(t *testing.T) {
	b := NewBaseline("1.2.3", "all", "1.27.5")
	out := b.Registry.Expose()
	for _, want := range []string{
		"# TYPE containix_build_info gauge\ncontainix_build_info{version=\"1.2.3\",role=\"all\",go_version=\"1.27.5\"} 1\n",
		"containix_http_in_flight_requests 0\n",
		"containix_ready 0\n",
		"containix_db_up 0\n",
		"containix_replica_draining 0\n",
		"containix_leader_lease_held{lease=\"maintenance\"} 0\n",
		"containix_leader_lease_term{lease=\"maintenance\"} 0\n",
		"containix_tasks{state=\"queued\"} 0\n",
		"containix_tasks{state=\"running\"} 0\n",
		"containix_ready_probe_failures_total{check=\"database\"} 0\n",
		"containix_ready_probe_failures_total{check=\"storage\"} 0\n",
		"containix_ready_probe_duration_seconds_count{check=\"database\"} 0\n",
		"containix_ready_probe_duration_seconds_count{check=\"storage\"} 0\n",
		"containix_db_errors_total{operation=\"ping\"} 0\n",
		"containix_rate_limit_rejected_total{tier=\"auth_ip\"} 0\n",
		"containix_rate_limit_rejected_total{tier=\"auth_account\"} 0\n",
		"containix_rate_limit_rejected_total{tier=\"api_default\"} 0\n",
		"containix_rate_limit_rejected_total{tier=\"tool\"} 0\n",
		"containix_rate_limit_buckets 0\n",
		"containix_rate_limit_evictions_total 0\n",
		"containix_rate_limit_errors_total 0\n",
		"containix_http_forwarded_header_rejected_total{header=\"forwarded\"} 0\n",
		"containix_http_forwarded_header_rejected_total{header=\"x_forwarded_for\"} 0\n",
		"containix_http_forwarded_header_rejected_total{header=\"x_forwarded_proto\"} 0\n",
		"containix_http_forwarded_header_rejected_total{header=\"x_forwarded_host\"} 0\n",
		"containix_http_request_id_fallback_total 0\n",
		"containix_audit_writes_total{outcome=\"failure\"} 0\n",
		"containix_audit_writes_total{outcome=\"success\"} 0\n",
		"containix_audit_dropped_total{reason=\"invalid_entry\"} 0\n",
		"containix_audit_dropped_total{reason=\"object_denial_flood\"} 0\n",
		"containix_audit_dropped_total{reason=\"sink_unavailable\"} 0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing baseline metric %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "request_id=") || strings.Contains(out, "client_ip=") || strings.Contains(out, "email=") {
		t.Fatalf("baseline must not use high-cardinality labels:\n%s", out)
	}
}

func TestMethodAndRouteNormalization(t *testing.T) {
	cases := map[string]string{
		"GET": "GET", "POST": "POST", "get": "OTHER", "BREW": "OTHER", "": "OTHER",
	}
	for in, want := range cases {
		if got := MethodLabel(in); got != want {
			t.Errorf("MethodLabel(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NormalizeRouteLabel("api.environments.list"); got != "api.environments.list" {
		t.Errorf("route normalization drifted: %q", got)
	}
	for _, bad := range []string{"", "/api/v1/environments/0190", "email@example.com", "route with space", "route?token=x"} {
		if got := NormalizeRouteLabel(bad); got != RouteUnmatched {
			t.Errorf("NormalizeRouteLabel(%q) = %q, want unmatched", bad, got)
		}
	}
}

func TestConcurrentMetricUpdates(t *testing.T) {
	b := NewBaseline("test", "all", "go")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				b.HTTPRequests.Inc("GET", "api.version.get", "200")
				b.HTTPDuration.Observe([]string{"GET", "api.version.get"}, 0.02)
				b.HTTPInFlight.Inc()
				_ = b.Registry.Expose()
				b.HTTPInFlight.Dec()
			}
		}()
	}
	wg.Wait()
	if got := b.HTTPRequests.Value("GET", "api.version.get", "200"); got != 1600 {
		t.Fatalf("counter = %v, want 1600", got)
	}
	if got := b.HTTPDuration.Count("GET", "api.version.get"); got != 1600 {
		t.Fatalf("histogram count = %d, want 1600", got)
	}
	if got := b.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight gauge = %v, want 0", got)
	}
}
