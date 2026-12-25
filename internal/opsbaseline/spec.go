// Package opsbaseline 固定 issue #36 的部署、可观测性与外挂工具基线声明。
//
// 本包只提供可测试的常量、配置变量名与探针/运维端点契约表，不实现配置加载、
// HTTP 路由、指标采集、外部工具调用或镜像构建；这些实现分别由 #38、#42、
// #103/#117 与 #153 承接。实现必须与本包常量保持一致，变更需同步规格与 ADR。
package opsbaseline

import (
	"net/http"
	"time"
)

const (
	// DefaultServerAddr 是 api/all 主监听地址，单端口提供页面、API、SSE/WS、
	// Agent 隧道、/internal/* 与探针/运维端点。
	DefaultServerAddr = ":8090"
	// DefaultWorkerAddr 是 worker 的运维监听地址，只提供探针/指标/pprof，
	// 不提供用户页面、API、隧道或内部转发。
	DefaultWorkerAddr = ":8091"

	DefaultRole            = "all"
	DefaultDBDriver        = "sqlite"
	DefaultDataDir         = ".tmp/data"
	DefaultShutdownTimeout = 30 * time.Second
	DefaultEventRetention  = 24 * time.Hour

	DefaultLogLevel             = "info"
	DefaultAccessLogSampleRate  = 1.0
	DefaultMetricsEnabled       = true
	DefaultPprofEnabled         = false
	DefaultTLSMinVersion        = "1.2"
	DefaultScanBackend          = "none"
	DefaultHelmBin              = "helm"
	DefaultTrivyBin             = "trivy"
	DefaultHelmTimeout          = 5 * time.Minute
	DefaultTrivyTimeout         = 5 * time.Minute
	HelmPinnedVersion           = "4.3.3"
	TrivyPinnedVersion          = "0.77.0"
	DefaultTrustedProxyMaxItems = 64
)

const (
	PathHealth       = "/health"
	PathReady        = "/ready"
	PathMetrics      = "/metrics"
	PathPprofPrefix  = "/debug/pprof/"
	PathPprofIndex   = "/debug/pprof/"
	PathPprofCmdline = "/debug/pprof/cmdline"
	PathPprofProfile = "/debug/pprof/profile"
	PathPprofSymbol  = "/debug/pprof/symbol"
	PathPprofTrace   = "/debug/pprof/trace"
)

// ServerConfigEnv 是服务端基线配置变量名（#38 实现加载与校验）。
// 秘密值的 _FILE 变体遵循规格中的统一规则；不在此重复列出。
const (
	EnvAddr                = "CONTAINIX_ADDR"
	EnvWorkerAddr          = "CONTAINIX_WORKER_ADDR"
	EnvRole                = "CONTAINIX_ROLE"
	EnvDBDriver            = "CONTAINIX_DB_DRIVER"
	EnvDatabaseURL         = "CONTAINIX_DATABASE_URL"
	EnvDataDir             = "CONTAINIX_DATA_DIR"
	EnvStorageDir          = "CONTAINIX_STORAGE_DIR"
	EnvHAEnabled           = "CONTAINIX_HA_ENABLED"
	EnvInternalURL         = "CONTAINIX_INTERNAL_URL"
	EnvInternalToken       = "CONTAINIX_INTERNAL_TOKEN"
	EnvShutdownTimeout     = "CONTAINIX_SHUTDOWN_TIMEOUT"
	EnvEventRetention      = "CONTAINIX_EVENT_RETENTION"
	EnvLogLevel            = "CONTAINIX_LOG_LEVEL"
	EnvAccessLogSampleRate = "CONTAINIX_LOG_REQUEST_SAMPLE_RATE"
	EnvPublicOrigin        = "CONTAINIX_PUBLIC_ORIGIN"
	EnvTrustedProxies      = "CONTAINIX_TRUSTED_PROXIES"
	EnvTLSEnabled          = "CONTAINIX_TLS_ENABLED"
	EnvTLSCertFile         = "CONTAINIX_TLS_CERT_FILE"
	EnvTLSKeyFile          = "CONTAINIX_TLS_KEY_FILE"
	EnvTLSMinVersion       = "CONTAINIX_TLS_MIN_VERSION"
	EnvMetricsEnabled      = "CONTAINIX_METRICS_ENABLED"
	EnvMetricsToken        = "CONTAINIX_METRICS_TOKEN"
	EnvPprofEnabled        = "CONTAINIX_PPROF_ENABLED"
	EnvPprofToken          = "CONTAINIX_PPROF_TOKEN"
	EnvKeyringFile         = "CONTAINIX_KEYRING_FILE"
	EnvScanBackend         = "CONTAINIX_SCAN_BACKEND"
	EnvHelmBin             = "CONTAINIX_HELM_BIN"
	EnvHelmTimeout         = "CONTAINIX_HELM_TIMEOUT"
	EnvTrivyBin            = "CONTAINIX_TRIVY_BIN"
	EnvTrivyTimeout        = "CONTAINIX_TRIVY_TIMEOUT"
	EnvTrivyCacheDir       = "CONTAINIX_TRIVY_CACHE_DIR"
	EnvTrivyOffline        = "CONTAINIX_TRIVY_OFFLINE"
)

// ServerConfigEnvs 是 ServerConfigEnv 常量的一览，供一致性测试使用。
var ServerConfigEnvs = []string{
	EnvAddr,
	EnvWorkerAddr,
	EnvRole,
	EnvDBDriver,
	EnvDatabaseURL,
	EnvDataDir,
	EnvStorageDir,
	EnvHAEnabled,
	EnvInternalURL,
	EnvInternalToken,
	EnvShutdownTimeout,
	EnvEventRetention,
	EnvLogLevel,
	EnvAccessLogSampleRate,
	EnvPublicOrigin,
	EnvTrustedProxies,
	EnvTLSEnabled,
	EnvTLSCertFile,
	EnvTLSKeyFile,
	EnvTLSMinVersion,
	EnvMetricsEnabled,
	EnvMetricsToken,
	EnvPprofEnabled,
	EnvPprofToken,
	EnvKeyringFile,
	EnvScanBackend,
	EnvHelmBin,
	EnvHelmTimeout,
	EnvTrivyBin,
	EnvTrivyTimeout,
	EnvTrivyCacheDir,
	EnvTrivyOffline,
}

// Endpoint 描述探针/运维端点的访问与默认开关基线。
// 路由实现在 #38/#42；本表是测试与文档的一致性事实源。
type Endpoint struct {
	Path              string
	Method            string
	Surface           string
	Auth              string
	DisabledByDefault bool
	RateLimitExempt   bool
}

const (
	AuthAnonymous   = "anonymous"
	AuthBearerToken = "bearer_token"
	SurfaceProbe    = "probe"
)

// OpsEndpoints 列出 #36 固定的探针与运维端点。
// /metrics 的 DisabledByDefault 为 false，但未配置 CONTAINIX_METRICS_TOKEN
// 时端点必须返回 404（受保护），配置令牌后要求 Bearer 认证。
var OpsEndpoints = []Endpoint{
	{Path: PathHealth, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthAnonymous, DisabledByDefault: false, RateLimitExempt: true},
	{Path: PathReady, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthAnonymous, DisabledByDefault: false, RateLimitExempt: true},
	{Path: PathMetrics, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthBearerToken, DisabledByDefault: false, RateLimitExempt: true},
	{Path: PathPprofIndex, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthBearerToken, DisabledByDefault: true, RateLimitExempt: true},
	{Path: PathPprofCmdline, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthBearerToken, DisabledByDefault: true, RateLimitExempt: true},
	{Path: PathPprofProfile, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthBearerToken, DisabledByDefault: true, RateLimitExempt: true},
	{Path: PathPprofSymbol, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthBearerToken, DisabledByDefault: true, RateLimitExempt: true},
	{Path: PathPprofTrace, Method: http.MethodGet, Surface: SurfaceProbe, Auth: AuthBearerToken, DisabledByDefault: true, RateLimitExempt: true},
}
