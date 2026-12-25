// 包 config 从进程环境加载并校验服务端运行时配置。
//
// 所有校验在绑定监听端口前完成并 fail-closed；错误消息只包含环境变量名与失败规则，
// 不包含任何配置值、秘密或密钥材料。秘密使用 Secret 类型，在日志与格式化输出中脱敏。
package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/imleafz/containix/internal/opsbaseline"
)

// Role 是服务端角色。
type Role string

const (
	RoleAPI    Role = "api"
	RoleWorker Role = "worker"
	RoleAll    Role = "all"
)

// ServesUsers 表示是否承担 api 用户/机器入口职责。
func (r Role) ServesUsers() bool { return r != RoleWorker }

// RunsWorker 表示是否承担 worker 后台任务与 leader 职责。
func (r Role) RunsWorker() bool { return r != RoleAPI }

// Secret 是脱敏秘密值；String/LogValue 均不输出原文。
type Secret string

const redacted = "[REDACTED]"

// String 实现 fmt.Stringer，防止秘密被格式化输出。
func (s Secret) String() string { return redacted }

// LogValue 实现 slog.LogValuer，防止秘密进入结构化日志。
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// Value 仅在受控的认证比较等内部路径中读取原文。
func (s Secret) Value() string { return string(s) }

// ValidationError 描述配置校验失败，仅含变量名与规则（绝不含值）。
type ValidationError struct {
	Var  string
	Rule string
}

func (e *ValidationError) Error() string { return e.Var + ": " + e.Rule }

func invalid(env, rule string) error { return &ValidationError{Var: env, Rule: rule} }

// Config 是校验通过的服务端配置。
type Config struct {
	Role            Role
	Addr            string
	WorkerAddr      string
	ShutdownTimeout time.Duration
	DataDir         string
	StorageDir      string
	// StorageDirExplicit 表示 STORAGE_DIR 是否由环境显式配置（HA 判定依赖此项）。
	StorageDirExplicit bool
	TrivyCacheDir      string

	DBDriver       string
	DatabaseURL    Secret
	HAEnabled      bool
	InternalURL    string
	InternalToken  Secret
	EventRetention time.Duration

	PublicOrigin   string
	TrustedProxies []*net.IPNet
	TLSEnabled     bool
	TLSCertFile    string
	TLSKeyFile     string
	TLSMinVersion  uint16

	LogLevel             slog.Level
	LogRequestSampleRate float64
	MetricsEnabled       bool
	MetricsToken         Secret
	PprofEnabled         bool
	PprofToken           Secret

	KeyringFile string

	ScanBackend  string
	TrivyBin     string
	TrivyTimeout time.Duration
	TrivyOffline bool
	HelmBin      string
	HelmTimeout  time.Duration

	lockFile *os.File
}

// HasHASignal 报告是否存在 HA/多进程信号（ADR 0006/0008/0014）。
func (c Config) HasHASignal() bool {
	return c.HAEnabled || c.InternalURL != "" || c.InternalToken.Value() != "" ||
		c.Role == RoleAPI || c.Role == RoleWorker
}

// DefaultStorageDir 是 <DATA_DIR>/storage 默认共享存储路径。
func (c Config) DefaultStorageDir() string {
	return filepath.Join(c.DataDir, opsbaseline.DefaultStorageSubdir)
}

// ListenAddr 返回本角色应绑定的监听地址；api/all 使用主监听，worker 使用运维监听。
func (c Config) ListenAddr() string {
	if c.Role == RoleWorker {
		return c.WorkerAddr
	}
	return c.Addr
}

// TLSConfig 返回内置 TLS 配置；未启用内置 TLS 时返回 nil。
func (c Config) TLSConfig() (*tls.Config, error) {
	if !c.TLSEnabled {
		return nil, nil
	}
	certPEM, err := os.ReadFile(c.TLSCertFile)
	if err != nil {
		return nil, invalid(opsbaseline.EnvTLSCertFile, "certificate must be a readable PEM chain")
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, invalid(opsbaseline.EnvTLSCertFile, "certificate must be a readable PEM chain")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, invalid(opsbaseline.EnvTLSCertFile, "certificate must be a valid PEM chain")
	}
	keyPEM, err := os.ReadFile(c.TLSKeyFile)
	if err != nil {
		return nil, invalid(opsbaseline.EnvTLSKeyFile, "private key must be a readable PEM")
	}
	if keyBlock, _ := pem.Decode(keyPEM); keyBlock == nil {
		return nil, invalid(opsbaseline.EnvTLSKeyFile, "private key must be a readable PEM")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, invalid(opsbaseline.EnvTLSKeyFile, "private key must be a valid PEM matching the certificate")
	}
	if len(cert.Certificate) == 0 {
		return nil, invalid(opsbaseline.EnvTLSCertFile, "certificate chain must contain a leaf")
	}
	return &tls.Config{
		MinVersion:   c.TLSMinVersion,
		Certificates: []tls.Certificate{cert},
	}, nil
}

// Prepare 创建并校验本地/共享目录；SQLite 单进程形态获取 DATA_DIR 独占锁。
// 必须在绑定监听端口之前调用。
func (c *Config) Prepare() error {
	if err := ensureWritableDir(opsbaseline.EnvDataDir, c.DataDir); err != nil {
		return err
	}
	if err := ensureWritableDir(opsbaseline.EnvStorageDir, c.StorageDir); err != nil {
		return err
	}
	if c.ScanBackend == "trivy-cli" {
		if err := ensureWritableDir(opsbaseline.EnvTrivyCacheDir, c.TrivyCacheDir); err != nil {
			return err
		}
	}
	if c.DBDriver == "sqlite" {
		lockPath := filepath.Join(c.DataDir, "containix.lock")
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return invalid(opsbaseline.EnvDataDir, "cannot open sqlite lock file")
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			return invalid(opsbaseline.EnvDataDir, "sqlite data directory is already locked by another process")
		}
		c.lockFile = f
	}
	return nil
}

// Close 释放启动阶段持有的资源（SQLite 独占锁）。
func (c *Config) Close() error {
	if c.lockFile == nil {
		return nil
	}
	f := c.lockFile
	c.lockFile = nil
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// SQLiteLockFile 返回 Prepare 获取的 SQLite 独占进程锁文件句柄（非 SQLite 或尚未 Prepare 时为 nil）。
// 该句柄归 Config 所有并由 Close 释放，可交给 store.WithHeldLockFile 避免重复获取同一把锁。
func (c Config) SQLiteLockFile() *os.File { return c.lockFile }

// Load 从当前进程环境加载、校验并准备运行时配置。
func Load() (Config, error) {
	return LoadFromEnviron(os.Environ())
}

// LoadFromEnviron 从 KEY=VALUE 列表加载并准备配置，供测试与组合根使用。
func LoadFromEnviron(environ []string) (Config, error) {
	cfg, err := Parse(environToMap(environ))
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Prepare(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func environToMap(environ []string) map[string]string {
	env := make(map[string]string, len(environ))
	for _, entry := range environ {
		if k, v, ok := strings.Cut(entry, "="); ok {
			env[k] = v
		}
	}
	return env
}

func ensureWritableDir(env, dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return invalid(env, "directory cannot be created")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return invalid(env, "path is not a directory")
	}
	probe, err := os.CreateTemp(dir, ".containix-probe-*")
	if err != nil {
		return invalid(env, "directory is not writable")
	}
	name := probe.Name()
	_, writeErr := probe.WriteString("ok")
	closeErr := probe.Close()
	removeErr := os.Remove(name)
	if writeErr != nil || closeErr != nil || removeErr != nil {
		return invalid(env, "directory is not writable")
	}
	return nil
}

// Parse 校验环境变量映射并返回配置（不创建目录、不获取文件锁、不监听端口）。
func Parse(env map[string]string) (Config, error) {
	get := func(k string) string { return env[k] }
	if err := checkUnsupportedSecretFiles(env); err != nil {
		return Config{}, err
	}

	cfg := Config{
		Role:                 Role(valueOr(get, opsbaseline.EnvRole, opsbaseline.DefaultRole)),
		Addr:                 valueOr(get, opsbaseline.EnvAddr, opsbaseline.DefaultServerAddr),
		WorkerAddr:           valueOr(get, opsbaseline.EnvWorkerAddr, opsbaseline.DefaultWorkerAddr),
		DBDriver:             valueOr(get, opsbaseline.EnvDBDriver, opsbaseline.DefaultDBDriver),
		HAEnabled:            false,
		EventRetention:       opsbaseline.DefaultEventRetention,
		LogLevel:             slog.LevelInfo,
		LogRequestSampleRate: opsbaseline.DefaultAccessLogSampleRate,
		MetricsEnabled:       opsbaseline.DefaultMetricsEnabled,
		PprofEnabled:         opsbaseline.DefaultPprofEnabled,
		ScanBackend:          opsbaseline.DefaultScanBackend,
		HelmBin:              opsbaseline.DefaultHelmBin,
		TrivyBin:             opsbaseline.DefaultTrivyBin,
	}

	var err error
	switch cfg.Role {
	case RoleAPI, RoleWorker, RoleAll:
	default:
		return Config{}, invalid(opsbaseline.EnvRole, "must be one of api, worker, all")
	}

	if cfg.Addr, err = parseAddr(opsbaseline.EnvAddr, cfg.Addr); err != nil {
		return Config{}, err
	}
	if cfg.WorkerAddr, err = parseAddr(opsbaseline.EnvWorkerAddr, cfg.WorkerAddr); err != nil {
		return Config{}, err
	}
	if cfg.ShutdownTimeout, err = parseDuration(opsbaseline.EnvShutdownTimeout,
		valueOr(get, opsbaseline.EnvShutdownTimeout, opsbaseline.DefaultShutdownTimeout.String()),
		time.Second, 10*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.EventRetention, err = parseDuration(opsbaseline.EnvEventRetention,
		valueOr(get, opsbaseline.EnvEventRetention, opsbaseline.DefaultEventRetention.String()),
		time.Hour, 7*24*time.Hour); err != nil {
		return Config{}, err
	}

	// 路径先解析为绝对且清理后的形式，供默认存储目录比较使用。
	dataDir := valueOr(get, opsbaseline.EnvDataDir, opsbaseline.DefaultDataDir)
	if dataDir == "" || strings.ContainsAny(dataDir, "\x00\r\n") {
		return Config{}, invalid(opsbaseline.EnvDataDir, "must be non-empty")
	}
	cfg.DataDir, err = absPath(opsbaseline.EnvDataDir, dataDir)
	if err != nil {
		return Config{}, err
	}
	storageRaw := get(opsbaseline.EnvStorageDir)
	cfg.StorageDirExplicit = storageRaw != ""
	if cfg.StorageDirExplicit {
		cfg.StorageDir, err = absPath(opsbaseline.EnvStorageDir, storageRaw)
		if err != nil {
			return Config{}, err
		}
	} else {
		cfg.StorageDir = cfg.DefaultStorageDir()
	}
	trivyCacheRaw := get(opsbaseline.EnvTrivyCacheDir)
	if trivyCacheRaw == "" {
		trivyCacheRaw = filepath.Join(cfg.DataDir, opsbaseline.DefaultTrivyCacheSubdir)
	}
	cfg.TrivyCacheDir, err = absPath(opsbaseline.EnvTrivyCacheDir, trivyCacheRaw)
	if err != nil {
		return Config{}, err
	}

	switch cfg.DBDriver {
	case "sqlite", "postgres":
	default:
		return Config{}, invalid(opsbaseline.EnvDBDriver, "must be one of sqlite, postgres")
	}
	if cfg.DatabaseURL, err = secretFromEnv(env, opsbaseline.EnvDatabaseURL); err != nil {
		return Config{}, err
	}
	if cfg.HAEnabled, err = parseBool(opsbaseline.EnvHAEnabled, get(opsbaseline.EnvHAEnabled), false); err != nil {
		return Config{}, err
	}
	if cfg.InternalURL = get(opsbaseline.EnvInternalURL); cfg.InternalURL != "" {
		if cfg.InternalURL, err = parseOrigin(opsbaseline.EnvInternalURL, cfg.InternalURL); err != nil {
			return Config{}, err
		}
	}
	if cfg.InternalToken, err = secretFromEnv(env, opsbaseline.EnvInternalToken); err != nil {
		return Config{}, err
	}

	if cfg.PublicOrigin = get(opsbaseline.EnvPublicOrigin); cfg.PublicOrigin != "" {
		if cfg.PublicOrigin, err = parseOrigin(opsbaseline.EnvPublicOrigin, cfg.PublicOrigin); err != nil {
			return Config{}, err
		}
	}
	if cfg.TrustedProxies, err = parseTrustedProxies(get(opsbaseline.EnvTrustedProxies)); err != nil {
		return Config{}, err
	}
	if cfg.TLSEnabled, err = parseBool(opsbaseline.EnvTLSEnabled, get(opsbaseline.EnvTLSEnabled), opsbaseline.DefaultTLSEnabled); err != nil {
		return Config{}, err
	}
	cfg.TLSCertFile = get(opsbaseline.EnvTLSCertFile)
	cfg.TLSKeyFile = get(opsbaseline.EnvTLSKeyFile)
	cfg.TLSMinVersion, err = parseTLSMinVersion(get(opsbaseline.EnvTLSMinVersion))
	if err != nil {
		return Config{}, err
	}
	if cfg.TLSEnabled {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return Config{}, invalid(opsbaseline.EnvTLSCertFile, "TLS_CERT_FILE and TLS_KEY_FILE are required when TLS is enabled")
		}
	}

	logLevel := get(opsbaseline.EnvLogLevel)
	if logLevel == "" {
		logLevel = opsbaseline.DefaultLogLevel
	}
	switch logLevel {
	case "debug":
		cfg.LogLevel = slog.LevelDebug
	case "info":
		cfg.LogLevel = slog.LevelInfo
	case "warn":
		cfg.LogLevel = slog.LevelWarn
	case "error":
		cfg.LogLevel = slog.LevelError
	default:
		return Config{}, invalid(opsbaseline.EnvLogLevel, "must be one of debug, info, warn, error")
	}
	rateRaw := get(opsbaseline.EnvAccessLogSampleRate)
	if rateRaw == "" {
		cfg.LogRequestSampleRate = opsbaseline.DefaultAccessLogSampleRate
	} else {
		var rate float64
		rate, err = parseUnitInterval(opsbaseline.EnvAccessLogSampleRate, rateRaw)
		if err != nil {
			return Config{}, err
		}
		cfg.LogRequestSampleRate = rate
	}

	if cfg.MetricsEnabled, err = parseBool(opsbaseline.EnvMetricsEnabled, get(opsbaseline.EnvMetricsEnabled), opsbaseline.DefaultMetricsEnabled); err != nil {
		return Config{}, err
	}
	if cfg.MetricsToken, err = secretFromEnv(env, opsbaseline.EnvMetricsToken); err != nil {
		return Config{}, err
	}
	if cfg.PprofEnabled, err = parseBool(opsbaseline.EnvPprofEnabled, get(opsbaseline.EnvPprofEnabled), opsbaseline.DefaultPprofEnabled); err != nil {
		return Config{}, err
	}
	if cfg.PprofToken, err = secretFromEnv(env, opsbaseline.EnvPprofToken); err != nil {
		return Config{}, err
	}

	cfg.KeyringFile = get(opsbaseline.EnvKeyringFile)

	scanBackend := get(opsbaseline.EnvScanBackend)
	if scanBackend == "" {
		scanBackend = opsbaseline.DefaultScanBackend
	}
	switch scanBackend {
	case "none", "trivy-cli":
		cfg.ScanBackend = scanBackend
	default:
		return Config{}, invalid(opsbaseline.EnvScanBackend, "must be one of none, trivy-cli")
	}
	if v := get(opsbaseline.EnvHelmBin); v != "" {
		cfg.HelmBin = v
	}
	if v := get(opsbaseline.EnvTrivyBin); v != "" {
		cfg.TrivyBin = v
	}
	if cfg.HelmTimeout, err = parseDuration(opsbaseline.EnvHelmTimeout,
		valueOr(get, opsbaseline.EnvHelmTimeout, opsbaseline.DefaultHelmTimeout.String()),
		30*time.Second, 30*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.TrivyTimeout, err = parseDuration(opsbaseline.EnvTrivyTimeout,
		valueOr(get, opsbaseline.EnvTrivyTimeout, opsbaseline.DefaultTrivyTimeout.String()),
		30*time.Second, 30*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.TrivyOffline, err = parseBool(opsbaseline.EnvTrivyOffline, get(opsbaseline.EnvTrivyOffline), false); err != nil {
		return Config{}, err
	}
	if err := validateTopology(&cfg, env); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// validateTopology 实现规格 §3.3 与 ADR 0006/0008/0011/0014/0025 的组合 fail-closed 规则。
func validateTopology(cfg *Config, env map[string]string) error {
	hasSignal := cfg.HasHASignal()
	if cfg.DBDriver == "sqlite" {
		if hasSignal || cfg.DatabaseURL.Value() != "" {
			return errors.New("sqlite requires CONTAINIX_ROLE=all and no HA/multi-process signals (CONTAINIX_HA_ENABLED, CONTAINIX_INTERNAL_URL, CONTAINIX_INTERNAL_TOKEN, role split) or CONTAINIX_DATABASE_URL")
		}
	} else {
		if cfg.DatabaseURL.Value() == "" {
			return invalid(opsbaseline.EnvDatabaseURL, "required when CONTAINIX_DB_DRIVER=postgres")
		}
		if err := validateDatabaseURL(cfg.DatabaseURL.Value()); err != nil {
			return err
		}
		if hasSignal {
			if !cfg.StorageDirExplicit || !filepath.IsAbs(env[opsbaseline.EnvStorageDir]) {
				return invalid(opsbaseline.EnvStorageDir, "must be explicitly configured as an absolute path under HA/multi-process signals")
			}
			if cfg.StorageDir == cfg.DefaultStorageDir() {
				return invalid(opsbaseline.EnvStorageDir, "must not equal default <CONTAINIX_DATA_DIR>/storage under HA/multi-process signals")
			}
		}
		if cfg.HAEnabled || cfg.InternalURL != "" {
			if cfg.InternalToken.Value() == "" {
				return invalid(opsbaseline.EnvInternalToken, "required when HA is enabled or internal forwarding is configured")
			}
		}
		if cfg.HAEnabled && cfg.Role != RoleWorker && cfg.InternalURL == "" {
			return invalid(opsbaseline.EnvInternalURL, "required for api/all roles when CONTAINIX_HA_ENABLED=true")
		}
	}
	if cfg.InternalToken.Value() != "" && len(cfg.InternalToken.Value()) < 32 {
		return invalid(opsbaseline.EnvInternalToken, "must be at least 32 bytes")
	}
	if cfg.MetricsToken.Value() != "" && len(cfg.MetricsToken.Value()) < 32 {
		return invalid(opsbaseline.EnvMetricsToken, "must be at least 32 bytes")
	}
	if cfg.PprofEnabled && cfg.PprofToken.Value() == "" {
		return invalid(opsbaseline.EnvPprofToken, "required when CONTAINIX_PPROF_ENABLED=true")
	}
	if cfg.PprofToken.Value() != "" && len(cfg.PprofToken.Value()) < 32 {
		return invalid(opsbaseline.EnvPprofToken, "must be at least 32 bytes")
	}
	if cfg.StorageDir == cfg.TrivyCacheDir || isSubpath(cfg.StorageDir, cfg.TrivyCacheDir) {
		return invalid(opsbaseline.EnvTrivyCacheDir, "must not be inside CONTAINIX_STORAGE_DIR")
	}
	if hasSignal && cfg.KeyringFile == "" {
		return invalid(opsbaseline.EnvKeyringFile, "required under HA/multi-process signals")
	}
	if cfg.KeyringFile != "" {
		cursorPrimary, err := validateKeyringFile(cfg.KeyringFile)
		if err != nil {
			return err
		}
		if hasSignal && !cursorPrimary {
			return invalid(opsbaseline.EnvKeyringFile, "requires a primary cursor key under HA/multi-process signals")
		}
	}
	if cfg.TLSEnabled {
		if _, err := cfg.TLSConfig(); err != nil {
			return err
		}
	}
	return nil
}

func valueOr(get func(string) string, key, fallback string) string {
	if v := get(key); v != "" {
		return v
	}
	return fallback
}

func parseAddr(env, raw string) (string, error) {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", invalid(env, "must be a valid host:port")
	}
	if strings.ContainsAny(host, " \t\r\n\x00") || strings.Contains(port, ":") {
		return "", invalid(env, "must be a valid host:port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return "", invalid(env, "port must be numeric and within 0..65535")
	}
	return raw, nil
}

func parseBool(env, raw string, def bool) (bool, error) {
	if raw == "" {
		return def, nil
	}
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, invalid(env, "must be true or false")
	}
}

func parseDuration(env, raw string, min, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil || d < min || d > max {
		return 0, invalid(env, fmt.Sprintf("must be a duration between %s and %s", min, max))
	}
	return d, nil
}

func parseUnitInterval(env, raw string) (float64, error) {
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
		return 0, invalid(env, "must be a number between 0 and 1")
	}
	return v, nil
}

func parseOrigin(env, raw string) (string, error) {
	// 拒绝原始字符串中的裸 '?' / '#'（ForceQuery、空查询、空片段等）。
	if strings.ContainsAny(raw, "?#") {
		return "", invalid(env, "must be an http(s)://host[:port] origin without query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", invalid(env, "must be an http(s)://host[:port] origin")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", invalid(env, "must be an http(s)://host[:port] origin without userinfo, path, query or fragment")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", invalid(env, "explicit port must be within 1..65535")
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", invalid(env, "explicit port must be within 1..65535")
		}
	}
	return strings.TrimSuffix(raw, "/"), nil
}

func parseTrustedProxies(raw string) ([]*net.IPNet, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > opsbaseline.DefaultTrustedProxyMaxItems {
		return nil, invalid(opsbaseline.EnvTrustedProxies, "at most 64 CIDR entries")
	}
	nets := make([]*net.IPNet, 0, len(parts))
	for _, p := range parts {
		entry := strings.TrimSpace(p)
		if entry == "" || strings.Contains(entry, "%") {
			return nil, invalid(opsbaseline.EnvTrustedProxies, "must contain only valid IP CIDRs without zones")
		}
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, invalid(opsbaseline.EnvTrustedProxies, "must contain only valid IP CIDRs without zones")
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

func parseTLSMinVersion(raw string) (uint16, error) {
	switch raw {
	case "", opsbaseline.DefaultTLSMinVersion:
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, invalid(opsbaseline.EnvTLSMinVersion, "must be 1.2 or 1.3")
	}
}

func validateDatabaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" || u.Opaque != "" {
		return invalid(opsbaseline.EnvDatabaseURL, "must be a valid postgres:// or postgresql:// DSN")
	}
	return nil
}

func absPath(env, raw string) (string, error) {
	if strings.ContainsAny(raw, "\x00\r\n") {
		return "", invalid(env, "must be a valid path")
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", invalid(env, "must be a valid path")
	}
	return filepath.Clean(abs), nil
}

func isSubpath(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func secretFromEnv(env map[string]string, name string) (Secret, error) {
	direct := env[name]
	fileVar := name + "_FILE"
	fromFile := env[fileVar]
	if direct != "" && fromFile != "" {
		return "", invalid(name, "must not be set together with "+fileVar)
	}
	if direct != "" {
		if err := validateSecretValue(name, direct); err != nil {
			return "", err
		}
		return Secret(direct), nil
	}
	if fromFile == "" {
		return "", nil
	}
	value, err := readSecretFile(fileVar, fromFile)
	if err != nil {
		return "", err
	}
	if err := validateSecretValue(name, value); err != nil {
		return "", err
	}
	return Secret(value), nil
}

const maxSecretFileBytes = 64 << 10

// readSecretFile 读取秘密文件：必须是存在且可读的普通文件，≤64 KiB，去末尾单个换行。
// 错误只输出环境变量名与规则，绝不回显文件内容或路径。
func readSecretFile(env, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", invalid(env, "must be a readable regular file")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", invalid(env, "must be a readable regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil || len(data) > maxSecretFileBytes {
		return "", invalid(env, "must be a readable regular file of at most 64 KiB")
	}
	value := string(data)
	value = strings.TrimSuffix(value, "\r\n")
	value = strings.TrimSuffix(value, "\n")
	return value, nil
}

func validateSecretValue(env, value string) error {
	if value == "" {
		return invalid(env, "must not be empty")
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f {
			return invalid(env, "must not contain whitespace or control characters")
		}
	}
	return nil
}
