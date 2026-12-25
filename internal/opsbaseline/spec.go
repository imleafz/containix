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
	DefaultTLSEnabled           = false
	DefaultTLSMinVersion        = "1.2"
	DefaultScanBackend          = "none"
	DefaultHelmBin              = "helm"
	DefaultTrivyBin             = "trivy"
	DefaultHelmTimeout          = 5 * time.Minute
	DefaultTrivyTimeout         = 5 * time.Minute
	HelmPinnedVersion           = "4.3.3"
	TrivyPinnedVersion          = "0.77.0"
	DefaultTrustedProxyMaxItems = 64
	DefaultStorageSubdir        = "storage"
	DefaultTrivyCacheSubdir     = "trivy-cache"
)

const (
	PathHealth       = "/health"
	PathReady        = "/ready"
	PathMetrics      = "/metrics"
	PathPprofPrefix  = "/debug/pprof/"
	PathPprofIndex   = "/debug/pprof/"
	PathPprofNamed   = "/debug/pprof/{profile}"
	PathPprofCmdline = "/debug/pprof/cmdline"
	PathPprofProfile = "/debug/pprof/profile"
	PathPprofSymbol  = "/debug/pprof/symbol"
	PathPprofTrace   = "/debug/pprof/trace"
)

// PprofNamedProfiles 是 /debug/pprof/{profile} 允许的固定单段命名 profile 集合。
var PprofNamedProfiles = []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"}

// ServerConfigEnv 是服务端基线配置变量名（#38 实现加载与校验）。
// 仅四个服务端秘密变量支持派生 `<VAR>_FILE` 变体（见 ServerSecretFileEnvs）；
// TLS_KEY_FILE/KEYRING_FILE 本身是显式文件路径，Agent token/enrollment 不派生 _FILE。
const (
	EnvAddr                = "CONTAINIX_ADDR"
	EnvWorkerAddr          = "CONTAINIX_WORKER_ADDR"
	EnvRole                = "CONTAINIX_ROLE"
	EnvDBDriver            = "CONTAINIX_DB_DRIVER"
	EnvDatabaseURL         = "CONTAINIX_DATABASE_URL"
	EnvDatabaseURLFile     = "CONTAINIX_DATABASE_URL_FILE"
	EnvDataDir             = "CONTAINIX_DATA_DIR"
	EnvStorageDir          = "CONTAINIX_STORAGE_DIR"
	EnvHAEnabled           = "CONTAINIX_HA_ENABLED"
	EnvInternalURL         = "CONTAINIX_INTERNAL_URL"
	EnvInternalToken       = "CONTAINIX_INTERNAL_TOKEN"
	EnvInternalTokenFile   = "CONTAINIX_INTERNAL_TOKEN_FILE"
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
	EnvMetricsTokenFile    = "CONTAINIX_METRICS_TOKEN_FILE"
	EnvPprofEnabled        = "CONTAINIX_PPROF_ENABLED"
	EnvPprofToken          = "CONTAINIX_PPROF_TOKEN"
	EnvPprofTokenFile      = "CONTAINIX_PPROF_TOKEN_FILE"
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
	EnvDatabaseURLFile,
	EnvDataDir,
	EnvStorageDir,
	EnvHAEnabled,
	EnvInternalURL,
	EnvInternalToken,
	EnvInternalTokenFile,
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
	EnvMetricsTokenFile,
	EnvPprofEnabled,
	EnvPprofToken,
	EnvPprofTokenFile,
	EnvKeyringFile,
	EnvScanBackend,
	EnvHelmBin,
	EnvHelmTimeout,
	EnvTrivyBin,
	EnvTrivyTimeout,
	EnvTrivyCacheDir,
	EnvTrivyOffline,
}

// ServerSecretFileEnvs 是支持由 `<VAR>_FILE` 文件注入的服务端秘密变量
// （与对应环境变量互斥）。CONTAINIX_TLS_KEY_FILE 与 CONTAINIX_KEYRING_FILE
// 本身即显式文件路径变量；Agent 的 CONTAINIX_AGENT_TOKEN /
// CONTAINIX_AGENT_ENROLLMENT_TOKEN 不派生 _FILE 变体。
var ServerSecretFileEnvs = []string{
	EnvDatabaseURLFile,
	EnvInternalTokenFile,
	EnvMetricsTokenFile,
	EnvPprofTokenFile,
}

// Endpoint 描述探针/运维端点的访问、默认开关与 RouteMeta 基线映射。
// 路由实现在 #38/#42/#43；本表是测试与文档的一致性事实源。
type Endpoint struct {
	Path                    string
	Method                  string
	ID                      string
	OperationID             string
	Surface                 string
	Auth                    string
	DisabledByDefault       bool
	RequiresConfiguredToken bool
	TokenEnv                string
	PathPrefix              bool
	RateLimitExempt         bool
}

const (
	// AuthPublic 是 RouteMeta auth 枚举中的公开/匿名访问值。
	AuthPublic   = "public"
	AuthOpsToken = "ops_token"
	SurfaceProbe = "probe"
)

// OpsEndpoints 列出 #36 固定的探针与运维端点及其 RouteMeta 映射。
// /metrics 的 DisabledByDefault 为 false，但未配置 CONTAINIX_METRICS_TOKEN
// 时端点必须返回 404（RequiresConfiguredToken=true）；启用后要求 Bearer 认证。
// /debug/pprof/ 是唯一允许以 `/` 结尾的前缀路径例外（PathPrefix=true），
// 其参数化命名 profile（/debug/pprof/{profile}）限定固定 profile 集合。
var OpsEndpoints = []Endpoint{
	{Path: PathHealth, Method: http.MethodGet, ID: "probe.health.get", OperationID: "getHealth", Surface: SurfaceProbe, Auth: AuthPublic, RateLimitExempt: true},
	{Path: PathReady, Method: http.MethodGet, ID: "probe.ready.get", OperationID: "getReady", Surface: SurfaceProbe, Auth: AuthPublic, RateLimitExempt: true},
	{Path: PathMetrics, Method: http.MethodGet, ID: "probe.metrics.get", OperationID: "getMetrics", Surface: SurfaceProbe, Auth: AuthOpsToken, RequiresConfiguredToken: true, TokenEnv: EnvMetricsToken, RateLimitExempt: true},
	{Path: PathPprofIndex, Method: http.MethodGet, ID: "probe.pprof.index.get", OperationID: "getPprofIndex", Surface: SurfaceProbe, Auth: AuthOpsToken, DisabledByDefault: true, RequiresConfiguredToken: true, TokenEnv: EnvPprofToken, PathPrefix: true, RateLimitExempt: true},
	{Path: PathPprofCmdline, Method: http.MethodGet, ID: "probe.pprof.cmdline.get", OperationID: "getPprofCmdline", Surface: SurfaceProbe, Auth: AuthOpsToken, DisabledByDefault: true, RequiresConfiguredToken: true, TokenEnv: EnvPprofToken, RateLimitExempt: true},
	{Path: PathPprofProfile, Method: http.MethodGet, ID: "probe.pprof.profile.get", OperationID: "getPprofProfile", Surface: SurfaceProbe, Auth: AuthOpsToken, DisabledByDefault: true, RequiresConfiguredToken: true, TokenEnv: EnvPprofToken, RateLimitExempt: true},
	{Path: PathPprofSymbol, Method: http.MethodGet, ID: "probe.pprof.symbol.get", OperationID: "getPprofSymbol", Surface: SurfaceProbe, Auth: AuthOpsToken, DisabledByDefault: true, RequiresConfiguredToken: true, TokenEnv: EnvPprofToken, RateLimitExempt: true},
	{Path: PathPprofTrace, Method: http.MethodGet, ID: "probe.pprof.trace.get", OperationID: "getPprofTrace", Surface: SurfaceProbe, Auth: AuthOpsToken, DisabledByDefault: true, RequiresConfiguredToken: true, TokenEnv: EnvPprofToken, RateLimitExempt: true},
}
