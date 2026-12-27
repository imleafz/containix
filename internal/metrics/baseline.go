package metrics

import "strings"

// 基线指标名（与部署、可观测性基线规格 §4.3 一致）。
const (
	MetricBuildInfo                    = "containix_build_info"
	MetricHTTPRequestsTotal            = "containix_http_requests_total"
	MetricHTTPRequestDurationSeconds   = "containix_http_request_duration_seconds"
	MetricHTTPInFlightRequests         = "containix_http_in_flight_requests"
	MetricReady                        = "containix_ready"
	MetricReadyProbeFailuresTotal      = "containix_ready_probe_failures_total"
	MetricReadyProbeDurationSeconds    = "containix_ready_probe_duration_seconds"
	MetricDBUp                         = "containix_db_up"
	MetricDBErrorsTotal                = "containix_db_errors_total"
	MetricRateLimitRejectedTotal       = "containix_rate_limit_rejected_total"
	MetricRateLimitBuckets             = "containix_rate_limit_buckets"
	MetricRateLimitEvictionsTotal      = "containix_rate_limit_evictions_total"
	MetricRateLimitErrorsTotal         = "containix_rate_limit_errors_total"
	MetricReplicaDraining              = "containix_replica_draining"
	MetricLeaderLeaseHeld              = "containix_leader_lease_held"
	MetricLeaderLeaseTerm              = "containix_leader_lease_term"
	MetricTasks                        = "containix_tasks"
	MetricForwardedHeaderRejectedTotal = "containix_http_forwarded_header_rejected_total"
	MetricRequestIDFallbackTotal       = "containix_http_request_id_fallback_total"
	MetricAuditWritesTotal             = "containix_audit_writes_total"
	MetricAuditDroppedTotal            = "containix_audit_dropped_total"
)

// 固定标签值枚举。
var (
	ReadyProbeChecks         = []string{"database", "storage"}
	RateLimitTiers           = []string{"auth_ip", "auth_account", "api_default", "tool"}
	LeaderLeaseNames         = []string{"maintenance"}
	TaskStateLabelVals       = []string{"queued", "running"}
	ForwardedHeaderLabelVals = []string{"forwarded", "x_forwarded_for", "x_forwarded_proto", "x_forwarded_host"}
	AuditWriteOutcomeVals    = []string{"success", "failure"}
	AuditDropReasonVals      = []string{"object_denial_flood", "invalid_entry", "sink_unavailable"}
)

const (
	LabelMethod    = "method"
	LabelRoute     = "route"
	LabelStatus    = "status"
	LabelCheck     = "check"
	LabelTier      = "tier"
	LabelHeader    = "header"
	LabelOperation = "operation"
	LabelLease     = "lease"
	LabelState     = "state"
	LabelOutcome   = "outcome"
	LabelReason    = "reason"

	RouteUnmatched = "unmatched"
)

// HTTPDurationBuckets 是规格建议的 HTTP 时延直方图桶边界（秒）。
var HTTPDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// DefaultDurationBuckets 返回 HTTP/就绪探测共用的时延桶副本。
func DefaultDurationBuckets() []float64 {
	return append([]float64(nil), HTTPDurationBuckets...)
}

// Baseline 持有本仓最低基线指标家族与其登记表。
type Baseline struct {
	Registry *Registry

	BuildInfo          *GaugeVec
	HTTPRequests       *CounterVec
	HTTPDuration       *HistogramVec
	HTTPInFlight       *Gauge
	Ready              *Gauge
	ReadyProbeFailures *CounterVec
	ReadyProbeDuration *HistogramVec
	DBUp               *Gauge
	DBErrors           *CounterVec
	RateLimitRejected  *CounterVec
	RateLimitBuckets   *Gauge
	RateLimitEvictions *Counter
	RateLimitErrors    *Counter
	ReplicaDraining    *Gauge
	LeaderLeaseHeld    *GaugeVec
	LeaderLeaseTerm    *GaugeVec
	Tasks              *GaugeVec
	ForwardedHeaderRej *CounterVec
	RequestIDFallbacks *Counter
	AuditWrites        *CounterVec
	AuditDropped       *CounterVec
}

// NewBaseline 构造包含固定枚举零值预初始化的基线指标集合。
func NewBaseline(version, role, goVersion string) *Baseline {
	reg := NewRegistry()
	b := &Baseline{
		Registry:  reg,
		BuildInfo: NewGaugeVec(MetricBuildInfo, "Build information.", []string{"version", "role", "go_version"}),
		HTTPRequests: NewCounterVec(MetricHTTPRequestsTotal, "Total non-exempt HTTP requests processed.",
			[]string{LabelMethod, LabelRoute, LabelStatus}),
		HTTPDuration: NewHistogramVec(MetricHTTPRequestDurationSeconds, "HTTP request handling latency in seconds.",
			[]string{LabelMethod, LabelRoute}, DefaultDurationBuckets()),
		HTTPInFlight: NewGauge(MetricHTTPInFlightRequests, "Current in-flight non-streaming HTTP requests."),
		Ready:        NewGauge(MetricReady, "Last readiness result (1 ready, 0 not ready)."),
		ReadyProbeFailures: NewCounterVec(MetricReadyProbeFailuresTotal, "Readiness probe failures.",
			[]string{LabelCheck}),
		ReadyProbeDuration: NewHistogramVec(MetricReadyProbeDurationSeconds, "Readiness probe duration in seconds.",
			[]string{LabelCheck}, DefaultDurationBuckets()),
		DBUp: NewGauge(MetricDBUp, "Last database connectivity result (1 up, 0 down)."),
		DBErrors: NewCounterVec(MetricDBErrorsTotal, "Database operation errors.",
			[]string{LabelOperation}),
		RateLimitRejected: NewCounterVec(MetricRateLimitRejectedTotal, "Rate-limited requests rejected with 429.",
			[]string{LabelTier}),
		RateLimitBuckets:   NewGauge(MetricRateLimitBuckets, "Current number of rate-limit token buckets."),
		RateLimitEvictions: NewCounter(MetricRateLimitEvictionsTotal, "Rate-limit bucket LRU evictions."),
		RateLimitErrors:    NewCounter(MetricRateLimitErrorsTotal, "Internal rate-limiter errors (fail-open)."),
		ReplicaDraining:    NewGauge(MetricReplicaDraining, "Whether this replica is draining (1 draining, 0 active)."),
		LeaderLeaseHeld:    NewGaugeVec(MetricLeaderLeaseHeld, "Whether this replica holds a singleton lease (1 held, 0 not held).", []string{LabelLease}),
		LeaderLeaseTerm:    NewGaugeVec(MetricLeaderLeaseTerm, "Current held singleton lease term (0 when not held).", []string{LabelLease}),
		Tasks:              NewGaugeVec(MetricTasks, "Current task queue counts by state.", []string{LabelState}),
		ForwardedHeaderRej: NewCounterVec(MetricForwardedHeaderRejectedTotal, "Malformed or untrusted forwarding headers rejected.",
			[]string{LabelHeader}),
		RequestIDFallbacks: NewCounter(MetricRequestIDFallbackTotal, "Request ID generation fallbacks after CSPRNG failure."),
		AuditWrites: NewCounterVec(MetricAuditWritesTotal, "Audit log write attempts by outcome.",
			[]string{LabelOutcome}),
		AuditDropped: NewCounterVec(MetricAuditDroppedTotal, "Audit events intentionally dropped under bounded policy.",
			[]string{LabelReason}),
	}
	for _, f := range []family{
		b.BuildInfo, b.HTTPRequests, b.HTTPDuration, b.HTTPInFlight, b.Ready,
		b.ReadyProbeFailures, b.ReadyProbeDuration, b.DBUp, b.DBErrors,
		b.RateLimitRejected, b.RateLimitBuckets, b.RateLimitEvictions, b.RateLimitErrors,
		b.ReplicaDraining, b.LeaderLeaseHeld, b.LeaderLeaseTerm, b.Tasks,
		b.ForwardedHeaderRej, b.RequestIDFallbacks, b.AuditWrites, b.AuditDropped,
	} {
		reg.MustRegister(f)
	}
	b.BuildInfo.Set(1, version, role, goVersion)
	b.HTTPInFlight.Set(0)
	b.Ready.Set(0)
	b.DBUp.Set(0)
	b.ReplicaDraining.Set(0)
	b.RateLimitBuckets.Set(0)
	for _, check := range ReadyProbeChecks {
		b.ReadyProbeFailures.Ensure(check)
		b.ReadyProbeDuration.Ensure(check)
	}
	for _, tier := range RateLimitTiers {
		b.RateLimitRejected.Ensure(tier)
	}
	for _, header := range ForwardedHeaderLabelVals {
		b.ForwardedHeaderRej.Ensure(header)
	}
	for _, lease := range LeaderLeaseNames {
		b.LeaderLeaseHeld.Ensure(lease)
		b.LeaderLeaseTerm.Ensure(lease)
	}
	for _, state := range TaskStateLabelVals {
		b.Tasks.Ensure(state)
	}
	for _, outcome := range AuditWriteOutcomeVals {
		b.AuditWrites.Ensure(outcome)
	}
	for _, reason := range AuditDropReasonVals {
		b.AuditDropped.Ensure(reason)
	}
	b.DBErrors.Ensure("ping")
	return b
}

// MethodLabel 把任意 HTTP 方法归一化为标准方法或 OTHER，避免高基数标签。
func MethodLabel(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
		return method
	default:
		return "OTHER"
	}
}

// NormalizeRouteLabel 保证 route 标签为有界的注册路由 ID（禁止原始路径/查询串/
// 任意用户值）；空值或非法形态回退 unmatched。
func NormalizeRouteLabel(route string) string {
	route = strings.TrimSpace(route)
	if route == "" || len(route) > 128 {
		return RouteUnmatched
	}
	for i := 0; i < len(route); i++ {
		c := route[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' {
			continue
		}
		return RouteUnmatched
	}
	return route
}
