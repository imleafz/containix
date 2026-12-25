package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/opsbaseline"
)

const testToken = "0123456789abcdef0123456789abcdef"

func baseEnv(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		opsbaseline.EnvDataDir: t.TempDir(),
	}
}

func pgEnv(t *testing.T) map[string]string {
	t.Helper()
	env := baseEnv(t)
	env[opsbaseline.EnvDBDriver] = "postgres"
	env[opsbaseline.EnvDatabaseURL] = "postgres://user:pass@127.0.0.1:5432/containix?sslmode=disable"
	return env
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeValidKeyring(t *testing.T, dir string, cursorPrimary bool) string {
	t.Helper()
	mat := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	states := `"state":"primary"`
	if !cursorPrimary {
		states = `"state":"secondary"`
	}
	content := fmt.Sprintf(`{
  "version": 1,
  "keys": [
    {"id":"env-primary","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":"%s","created_at":"2026-01-01T00:00:00Z"},
    {"id":"cursor-key","purpose":"cursor","alg":"hmac-sha256",%s,"material":"%s","created_at":"2026-01-01T00:00:00Z"},
    {"id":"old-key","purpose":"cursor","alg":"hmac-sha256","state":"retired","created_at":"2025-01-01T00:00:00Z"}
  ]
}`, mat, states, mat)
	return writeFile(t, dir, "keyring.json", content)
}

func assertNoSecret(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("error leaked secret %q: %s", s, msg)
		}
	}
}

func TestParseDefaults(t *testing.T) {
	env := baseEnv(t)
	cfg, err := Parse(env)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Role != RoleAll || cfg.Addr != ":8090" || cfg.WorkerAddr != ":8091" {
		t.Fatalf("unexpected role/addrs: %+v", cfg)
	}
	if cfg.DBDriver != "sqlite" || cfg.HAEnabled || cfg.HasHASignal() {
		t.Fatalf("unexpected db/ha: %+v", cfg)
	}
	if cfg.DataDir != env[opsbaseline.EnvDataDir] || cfg.StorageDir != filepath.Join(cfg.DataDir, "storage") || cfg.StorageDirExplicit {
		t.Fatalf("unexpected dirs: %+v", cfg)
	}
	if cfg.TrivyCacheDir != filepath.Join(cfg.DataDir, "trivy-cache") {
		t.Fatalf("unexpected trivy cache: %q", cfg.TrivyCacheDir)
	}
	if cfg.ShutdownTimeout != 30*time.Second || cfg.EventRetention != 24*time.Hour {
		t.Fatalf("unexpected durations: %+v", cfg)
	}
	if cfg.LogLevel != slog.LevelInfo || cfg.LogRequestSampleRate != 1.0 {
		t.Fatalf("unexpected logging: %+v", cfg)
	}
	if !cfg.MetricsEnabled || cfg.MetricsToken.Value() != "" || cfg.PprofEnabled {
		t.Fatalf("unexpected observability defaults: %+v", cfg)
	}
	if cfg.TLSEnabled || cfg.TLSMinVersion != tls.VersionTLS12 {
		t.Fatalf("unexpected TLS defaults: %+v", cfg)
	}
	if cfg.ScanBackend != "none" || cfg.HelmBin != "helm" || cfg.TrivyBin != "trivy" ||
		cfg.HelmTimeout != 5*time.Minute || cfg.TrivyTimeout != 5*time.Minute || cfg.TrivyOffline {
		t.Fatalf("unexpected tool defaults: %+v", cfg)
	}
	if !cfg.Role.ServesUsers() || !cfg.Role.RunsWorker() || cfg.ListenAddr() != ":8090" {
		t.Fatalf("unexpected role capabilities: %+v", cfg)
	}
}

func TestParseInvalidValues(t *testing.T) {
	validToken := testToken
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"unknown role", map[string]string{opsbaseline.EnvRole: "proxy"}, opsbaseline.EnvRole},
		{"uppercase role", map[string]string{opsbaseline.EnvRole: "API"}, opsbaseline.EnvRole},
		{"invalid addr", map[string]string{opsbaseline.EnvAddr: "8090"}, opsbaseline.EnvAddr},
		{"bad port", map[string]string{opsbaseline.EnvAddr: ":99999"}, opsbaseline.EnvAddr},
		{"bad worker addr", map[string]string{opsbaseline.EnvWorkerAddr: "host"}, opsbaseline.EnvWorkerAddr},
		{"bad db driver", map[string]string{opsbaseline.EnvDBDriver: "mysql"}, opsbaseline.EnvDBDriver},
		{"bad shutdown", map[string]string{opsbaseline.EnvShutdownTimeout: "500ms"}, opsbaseline.EnvShutdownTimeout},
		{"bad retention", map[string]string{opsbaseline.EnvEventRetention: "30m"}, opsbaseline.EnvEventRetention},
		{"bad bool", map[string]string{opsbaseline.EnvHAEnabled: "TRUE"}, opsbaseline.EnvHAEnabled},
		{"bad log level", map[string]string{opsbaseline.EnvLogLevel: "trace"}, opsbaseline.EnvLogLevel},
		{"bad sample rate", map[string]string{opsbaseline.EnvAccessLogSampleRate: "1.5"}, opsbaseline.EnvAccessLogSampleRate},
		{"nan sample rate", map[string]string{opsbaseline.EnvAccessLogSampleRate: "NaN"}, opsbaseline.EnvAccessLogSampleRate},
		{"bad tls min", map[string]string{opsbaseline.EnvTLSMinVersion: "1.1"}, opsbaseline.EnvTLSMinVersion},
		{"bad scan backend", map[string]string{opsbaseline.EnvScanBackend: "clambda"}, opsbaseline.EnvScanBackend},
		{"trusted proxy zone", map[string]string{opsbaseline.EnvTrustedProxies: "fe80::1%eth0/128"}, opsbaseline.EnvTrustedProxies},
		{"trusted proxy hostname", map[string]string{opsbaseline.EnvTrustedProxies: "localhost/32"}, opsbaseline.EnvTrustedProxies},
		{"trusted proxy empty entry", map[string]string{opsbaseline.EnvTrustedProxies: "127.0.0.1/32,"}, opsbaseline.EnvTrustedProxies},
		{"bad public origin", map[string]string{opsbaseline.EnvPublicOrigin: "https://example.com/path"}, opsbaseline.EnvPublicOrigin},
		{"public origin userinfo", map[string]string{opsbaseline.EnvPublicOrigin: "https://u@example.com"}, opsbaseline.EnvPublicOrigin},
		{"public origin force query", map[string]string{opsbaseline.EnvPublicOrigin: "https://example.com?"}, opsbaseline.EnvPublicOrigin},
		{"public origin bare fragment", map[string]string{opsbaseline.EnvPublicOrigin: "https://example.com#"}, opsbaseline.EnvPublicOrigin},
		{"public origin query", map[string]string{opsbaseline.EnvPublicOrigin: "https://example.com?a=1"}, opsbaseline.EnvPublicOrigin},
		{"public origin port overflow", map[string]string{opsbaseline.EnvPublicOrigin: "https://example.com:99999"}, opsbaseline.EnvPublicOrigin},
		{"public origin port zero", map[string]string{opsbaseline.EnvPublicOrigin: "https://example.com:0"}, opsbaseline.EnvPublicOrigin},
		{"public origin empty port", map[string]string{opsbaseline.EnvPublicOrigin: "https://example.com:"}, opsbaseline.EnvPublicOrigin},
		{"internal url force query", map[string]string{opsbaseline.EnvInternalURL: "http://10.0.0.1:8090?"}, opsbaseline.EnvInternalURL},
		{"internal url port overflow", map[string]string{opsbaseline.EnvInternalURL: "http://10.0.0.1:65536"}, opsbaseline.EnvInternalURL},
		{"bad internal url", map[string]string{opsbaseline.EnvInternalURL: "ftp://10.0.0.1"}, opsbaseline.EnvInternalURL},
		{"internal url path", map[string]string{opsbaseline.EnvInternalURL: "http://10.0.0.1:8090/api"}, opsbaseline.EnvInternalURL},
		{"internal token too short", map[string]string{opsbaseline.EnvInternalToken: "short"}, opsbaseline.EnvInternalToken},
		{"metrics token too short", map[string]string{opsbaseline.EnvMetricsToken: "short"}, opsbaseline.EnvMetricsToken},
		{"pprof token too short without pprof", map[string]string{opsbaseline.EnvPprofToken: "short"}, opsbaseline.EnvPprofToken},
		{"pprof enabled without token", map[string]string{opsbaseline.EnvPprofEnabled: "true"}, opsbaseline.EnvPprofToken},
		{"tls enabled without cert", map[string]string{opsbaseline.EnvTLSEnabled: "true"}, opsbaseline.EnvTLSCertFile},
		{"sqlite with database url", map[string]string{opsbaseline.EnvDatabaseURL: "postgres://u:p@h/db"}, opsbaseline.EnvDatabaseURL},
		{"unknown _FILE", map[string]string{"CONTAINIX_LOG_LEVEL_FILE": "/tmp/level"}, "CONTAINIX_LOG_LEVEL_FILE"},
		{"agent token _FILE rejected", map[string]string{"CONTAINIX_AGENT_TOKEN_FILE": "/tmp/token"}, "CONTAINIX_AGENT_TOKEN_FILE"},
		{"bad trivy timeout", map[string]string{opsbaseline.EnvTrivyTimeout: "10s"}, opsbaseline.EnvTrivyTimeout},
		{"bad helm timeout", map[string]string{opsbaseline.EnvHelmTimeout: "1h"}, opsbaseline.EnvHelmTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv(t)
			for k, v := range tc.env {
				env[k] = v
			}
			_, err := Parse(env)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q in error, got %q", tc.want, err)
			}
			assertNoSecret(t, err, validToken, "u:p@h")
		})
	}
}

func TestParseURLNormalizationAndProxies(t *testing.T) {
	env := pgEnv(t)
	env[opsbaseline.EnvInternalURL] = "http://10.0.1.11:8090/"
	env[opsbaseline.EnvInternalToken] = testToken
	env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
	env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
	env[opsbaseline.EnvPublicOrigin] = "https://containix.example.com/"
	env[opsbaseline.EnvTrustedProxies] = " 10.0.0.0/8 , 192.168.1.10/32 "
	env[opsbaseline.EnvLogLevel] = "debug"
	env[opsbaseline.EnvAccessLogSampleRate] = "0.25"
	env[opsbaseline.EnvTLSMinVersion] = "1.3"
	cfg, err := Parse(env)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.InternalURL != "http://10.0.1.11:8090" || cfg.PublicOrigin != "https://containix.example.com" {
		t.Fatalf("unexpected normalized URLs: internal=%q public=%q", cfg.InternalURL, cfg.PublicOrigin)
	}
	if len(cfg.TrustedProxies) != 2 {
		t.Fatalf("expected 2 trusted proxies, got %d", len(cfg.TrustedProxies))
	}
	if cfg.LogLevel != slog.LevelDebug || cfg.LogRequestSampleRate != 0.25 || cfg.TLSMinVersion != tls.VersionTLS13 {
		t.Fatalf("unexpected parsed values: %+v", cfg)
	}
}

func TestSecretFileVariants(t *testing.T) {
	t.Run("trims single trailing newline and CRLF", func(t *testing.T) {
		env := pgEnv(t)
		delete(env, opsbaseline.EnvDatabaseURL)
		env[opsbaseline.EnvDatabaseURLFile] = writeFile(t, t.TempDir(), "dsn", "postgres://u:p@h/db\r\n")
		env[opsbaseline.EnvInternalTokenFile] = writeFile(t, t.TempDir(), "token", testToken+"\n")
		env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
		cfg, err := Parse(env)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if cfg.DatabaseURL.Value() != "postgres://u:p@h/db" || cfg.InternalToken.Value() != testToken {
			t.Fatalf("unexpected secrets: dsn=%q token=%q", cfg.DatabaseURL, cfg.InternalToken)
		}
	})
	t.Run("mutual exclusion", func(t *testing.T) {
		env := pgEnv(t)
		env[opsbaseline.EnvDatabaseURLFile] = writeFile(t, t.TempDir(), "dsn", "postgres://u:p@h/db")
		_, err := Parse(env)
		if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvDatabaseURL) {
			t.Fatalf("expected mutual exclusion error, got %v", err)
		}
	})
	t.Run("missing and non-regular and oversized", func(t *testing.T) {
		for _, setup := range []struct {
			name string
			path func(t *testing.T) string
		}{
			{"missing", func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }},
			{"directory", func(t *testing.T) string { return t.TempDir() }},
			{"oversized", func(t *testing.T) string {
				return writeFile(t, t.TempDir(), "big", strings.Repeat("a", 64<<10+1))
			}},
			{"whitespace", func(t *testing.T) string {
				return writeFile(t, t.TempDir(), "ws", testToken+" trailing")
			}},
		} {
			t.Run(setup.name, func(t *testing.T) {
				env := pgEnv(t)
				delete(env, opsbaseline.EnvDatabaseURL)
				env[opsbaseline.EnvDatabaseURLFile] = setup.path(t)
				_, err := Parse(env)
				if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvDatabaseURL) {
					t.Fatalf("expected fail-closed error for %s, got %v", setup.name, err)
				}
				assertNoSecret(t, err, testToken)
			})
		}
	})
	t.Run("secret redaction", func(t *testing.T) {
		s := Secret("TOP_SECRET_VALUE")
		if fmt.Sprintf("%v", s) != "[REDACTED]" {
			t.Fatal("secret formatted in plain text")
		}
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("test", "token", s)
		if strings.Contains(buf.String(), "TOP_SECRET_VALUE") {
			t.Fatalf("secret leaked to slog: %s", buf.String())
		}
	})
}

func TestSQLiteFailClosedMatrix(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"role api", map[string]string{opsbaseline.EnvRole: "api"}},
		{"role worker", map[string]string{opsbaseline.EnvRole: "worker"}},
		{"ha enabled", map[string]string{opsbaseline.EnvHAEnabled: "true"}},
		{"internal url", map[string]string{opsbaseline.EnvInternalURL: "http://10.0.0.1:8090"}},
		{"internal token", map[string]string{opsbaseline.EnvInternalToken: testToken}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv(t)
			for k, v := range tc.env {
				env[k] = v
			}
			_, err := Parse(env)
			if err == nil {
				t.Fatalf("expected sqlite fail-closed for %s", tc.name)
			}
			assertNoSecret(t, err, testToken)
		})
	}
}

func TestHAAndRoleSplitTopology(t *testing.T) {
	t.Run("single api/worker split allowed", func(t *testing.T) {
		env := pgEnv(t)
		env[opsbaseline.EnvRole] = "api"
		env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
		cfg, err := Parse(env)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if !cfg.HasHASignal() || cfg.HAEnabled || cfg.StorageDir != env[opsbaseline.EnvStorageDir] {
			t.Fatalf("unexpected single split config: %+v", cfg)
		}
	})
	t.Run("HA missing internal url for api", func(t *testing.T) {
		env := pgEnv(t)
		env[opsbaseline.EnvRole] = "api"
		env[opsbaseline.EnvHAEnabled] = "true"
		env[opsbaseline.EnvInternalToken] = testToken
		env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
		_, err := Parse(env)
		if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvInternalURL) {
			t.Fatalf("expected INTERNAL_URL error, got %v", err)
		}
	})
	t.Run("HA worker needs no internal url", func(t *testing.T) {
		env := pgEnv(t)
		env[opsbaseline.EnvRole] = "worker"
		env[opsbaseline.EnvHAEnabled] = "true"
		env[opsbaseline.EnvInternalToken] = testToken
		env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
		cfg, err := Parse(env)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if cfg.Role.ServesUsers() || !cfg.Role.RunsWorker() || cfg.ListenAddr() != cfg.WorkerAddr {
			t.Fatalf("unexpected worker role config: %+v", cfg)
		}
	})
	t.Run("HA missing token", func(t *testing.T) {
		env := pgEnv(t)
		env[opsbaseline.EnvHAEnabled] = "true"
		env[opsbaseline.EnvInternalURL] = "http://10.0.0.1:8090"
		env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
		_, err := Parse(env)
		if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvInternalToken) {
			t.Fatalf("expected INTERNAL_TOKEN error, got %v", err)
		}
	})
	t.Run("internal url without token", func(t *testing.T) {
		env := pgEnv(t)
		env[opsbaseline.EnvInternalURL] = "http://10.0.0.1:8090"
		env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
		_, err := Parse(env)
		if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvInternalToken) {
			t.Fatalf("expected INTERNAL_TOKEN error, got %v", err)
		}
	})
	for _, tc := range []struct {
		name string
		set  func(t *testing.T, env map[string]string, dataDir string)
		want string
	}{
		{"storage default", func(t *testing.T, env map[string]string, dataDir string) {
			// 未显式设置 STORAGE_DIR
		}, opsbaseline.EnvStorageDir},
		{"storage relative", func(t *testing.T, env map[string]string, dataDir string) {
			env[opsbaseline.EnvStorageDir] = "relative/shared"
		}, opsbaseline.EnvStorageDir},
		{"storage equals default", func(t *testing.T, env map[string]string, dataDir string) {
			env[opsbaseline.EnvStorageDir] = filepath.Join(dataDir, "storage")
		}, opsbaseline.EnvStorageDir},
		{"keyring missing", func(t *testing.T, env map[string]string, dataDir string) {
			env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		}, opsbaseline.EnvKeyringFile},
		{"keyring without cursor primary", func(t *testing.T, env map[string]string, dataDir string) {
			env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
			env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), false)
		}, opsbaseline.EnvKeyringFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := pgEnv(t)
			env[opsbaseline.EnvHAEnabled] = "true"
			env[opsbaseline.EnvInternalToken] = testToken
			env[opsbaseline.EnvInternalURL] = "http://10.0.0.1:8090"
			tc.set(t, env, env[opsbaseline.EnvDataDir])
			_, err := Parse(env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s error, got %v", tc.want, err)
			}
			assertNoSecret(t, err, testToken)
		})
	}
	t.Run("trivy cache inside shared storage rejected", func(t *testing.T) {
		env := pgEnv(t)
		shared := filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvStorageDir] = shared
		env[opsbaseline.EnvTrivyCacheDir] = filepath.Join(shared, "trivy")
		_, err := Parse(env)
		if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvTrivyCacheDir) {
			t.Fatalf("expected TRIVY_CACHE_DIR error, got %v", err)
		}
	})
}

func TestPrepareAndSQLiteLock(t *testing.T) {
	dir := t.TempDir()
	vars := []string{opsbaseline.EnvDataDir + "=" + dir}
	first, err := LoadFromEnviron(vars)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "containix.lock")); err != nil {
		t.Fatalf("lock file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "storage")); err != nil {
		t.Fatalf("storage dir not created: %v", err)
	}
	_, err = LoadFromEnviron(vars)
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("expected lock conflict, got %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	second, err := LoadFromEnviron(vars)
	if err != nil {
		t.Fatalf("load after lock release: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("close second: %v", err)
	}
}

func TestTLSConfig(t *testing.T) {
	certFile, keyFile := generateSelfSigned(t)
	env := baseEnv(t)
	env[opsbaseline.EnvTLSEnabled] = "true"
	env[opsbaseline.EnvTLSCertFile] = certFile
	env[opsbaseline.EnvTLSKeyFile] = keyFile
	env[opsbaseline.EnvTLSMinVersion] = "1.3"
	cfg, err := Parse(env)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tlsCfg, err := cfg.TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 || len(tlsCfg.Certificates) != 1 {
		t.Fatalf("unexpected tls config: %+v", tlsCfg)
	}
	// 分别归因 CERT / KEY 变量名，错误不回显路径或文件内容。
	for _, tc := range []struct {
		name      string
		cert, key string
		wantVar   string
	}{
		{"invalid cert", writeFile(t, t.TempDir(), "bad.pem", "not-a-cert"), keyFile, opsbaseline.EnvTLSCertFile},
		{"missing key", certFile, filepath.Join(t.TempDir(), "missing.key"), opsbaseline.EnvTLSKeyFile},
		{"invalid key", certFile, writeFile(t, t.TempDir(), "bad.key", "not-a-key"), opsbaseline.EnvTLSKeyFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := baseEnv(t)
			e[opsbaseline.EnvTLSEnabled] = "true"
			e[opsbaseline.EnvTLSCertFile] = tc.cert
			e[opsbaseline.EnvTLSKeyFile] = tc.key
			_, err := Parse(e)
			if err == nil || !strings.Contains(err.Error(), tc.wantVar) {
				t.Fatalf("expected %s error, got %v", tc.wantVar, err)
			}
			assertNoSecret(t, err, "not-a-cert", "not-a-key")
		})
	}
	_, otherKey := generateSelfSigned(t)
	e := baseEnv(t)
	e[opsbaseline.EnvTLSEnabled] = "true"
	e[opsbaseline.EnvTLSCertFile] = certFile
	e[opsbaseline.EnvTLSKeyFile] = otherKey
	_, err = Parse(e)
	if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvTLSKeyFile) {
		t.Fatalf("expected mismatched key error attributed to TLS_KEY_FILE, got %v", err)
	}
}

func TestOriginIPv6WithoutPort(t *testing.T) {
	env := pgEnv(t)
	env[opsbaseline.EnvPublicOrigin] = "https://[::1]/"
	env[opsbaseline.EnvInternalURL] = "http://[::1]:8090/"
	env[opsbaseline.EnvInternalToken] = testToken
	env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
	env[opsbaseline.EnvKeyringFile] = writeValidKeyring(t, t.TempDir(), true)
	cfg, err := Parse(env)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.PublicOrigin != "https://[::1]" || cfg.InternalURL != "http://[::1]:8090" {
		t.Fatalf("unexpected IPv6 origins: public=%q internal=%q", cfg.PublicOrigin, cfg.InternalURL)
	}
}

func TestSecretFileMode0644(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(testToken), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(map[string]string{opsbaseline.EnvMetricsTokenFile: path})
	if err != nil {
		t.Fatalf("0644 secret file should be readable: %v", err)
	}
	if cfg.MetricsToken.Value() != testToken {
		t.Fatal("unexpected token value")
	}
}

func generateSelfSigned(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	priv := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return writeFile(t, dir, "cert.pem", string(cert)), writeFile(t, dir, "key.pem", string(priv))
}
