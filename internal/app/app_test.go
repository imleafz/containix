package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/opsbaseline"
)

const token32 = "0123456789abcdef0123456789abcdef"

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func setupApp(t *testing.T, overrides map[string]string) (*app.App, context.CancelFunc, func() error, *syncBuffer) {
	t.Helper()
	env := map[string]string{
		opsbaseline.EnvDataDir:    t.TempDir(),
		opsbaseline.EnvAddr:       "127.0.0.1:0",
		opsbaseline.EnvWorkerAddr: "127.0.0.1:0",
	}
	// api/worker 角色本身即 HA/多进程信号，需使用满足 fail-closed 矩阵的 PostgreSQL 配置。
	if role := overrides[opsbaseline.EnvRole]; role == "api" || role == "worker" {
		env[opsbaseline.EnvDBDriver] = "postgres"
		env[opsbaseline.EnvDatabaseURL] = "postgres://user:pass@127.0.0.1:5432/containix?sslmode=disable"
		env[opsbaseline.EnvStorageDir] = filepath.Join(t.TempDir(), "shared")
		env[opsbaseline.EnvKeyringFile] = writeKeyring(t)
	}
	for k, v := range overrides {
		env[k] = v
	}
	vars := make([]string, 0, len(env))
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	cfg, err := config.LoadFromEnviron(vars)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	buf := &syncBuffer{}
	log := app.NewLogger(buf, cfg.LogLevel, cfg.Role)
	a, err := app.New(cfg, log, appTestOptions()...)
	if err != nil {
		t.Fatalf("new app: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Start(); err != nil {
		cancel()
		t.Fatalf("start app: %v", err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- a.Wait(ctx) }()
	var once sync.Once
	var waitErr error
	wait := func() error {
		once.Do(func() {
			select {
			case waitErr = <-errCh:
			case <-time.After(5 * time.Second):
				waitErr = fmt.Errorf("app did not shut down in time")
			}
		})
		return waitErr
	}
	t.Cleanup(func() {
		cancel()
		if err := wait(); err != nil {
			t.Errorf("wait app: %v", err)
		}
	})
	return a, cancel, wait, buf
}

func writeKeyring(t *testing.T) string {
	t.Helper()
	mat := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	content := `{"version":1,"keys":[{"id":"cursor-p","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":"` + mat + `","created_at":"2026-01-01T00:00:00Z"}]}`
	path := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func get(t *testing.T, client *http.Client, url string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

var uuidv7Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestRoleProbesAndRequestID(t *testing.T) {
	client := &http.Client{Timeout: 3 * time.Second}
	cases := []struct {
		role      string
		wantUsers bool
	}{
		{"all", true},
		{"api", true},
		{"worker", false},
	}
	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			a, _, _, _ := setupApp(t, map[string]string{opsbaseline.EnvRole: tc.role})
			base := "http://" + a.Addr()
			resp, body := get(t, client, base+"/health", nil)
			if resp.StatusCode != 200 || body != "ok\n" {
				t.Fatalf("/health: %d %q", resp.StatusCode, body)
			}
			if !uuidv7Pattern.MatchString(resp.Header.Get("X-Request-Id")) {
				t.Fatalf("invalid X-Request-Id: %q", resp.Header.Get("X-Request-Id"))
			}
			if resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("missing no-store: %v", resp.Header)
			}
			// 未接入 store 时必须明确未就绪，禁止假 200。
			resp, body = get(t, client, base+"/ready", nil)
			if resp.StatusCode != 503 || body != "not ready\n" {
				t.Fatalf("/ready: %d %q", resp.StatusCode, body)
			}
			resp, _ = get(t, client, base+"/api/v1/version", nil)
			if tc.wantUsers && resp.StatusCode != 200 {
				t.Fatalf("/api/v1/version: %d", resp.StatusCode)
			}
			if !tc.wantUsers && resp.StatusCode != 404 {
				t.Fatalf("worker must return 404 for user routes, got %d", resp.StatusCode)
			}
			resp, _ = get(t, client, base+"/", nil)
			if tc.wantUsers && resp.StatusCode != 200 {
				t.Fatalf("/: %d", resp.StatusCode)
			}
			if !tc.wantUsers && resp.StatusCode != 404 {
				t.Fatalf("worker / must be 404, got %d", resp.StatusCode)
			}
		})
	}
}

func TestMetricsTokenProtection(t *testing.T) {
	client := &http.Client{Timeout: 3 * time.Second}
	t.Run("disabled without token", func(t *testing.T) {
		a, _, _, _ := setupApp(t, nil)
		resp, _ := get(t, client, "http://"+a.Addr()+"/metrics", nil)
		if resp.StatusCode != 404 {
			t.Fatalf("expected 404, got %d", resp.StatusCode)
		}
	})
	t.Run("explicitly disabled", func(t *testing.T) {
		a, _, _, _ := setupApp(t, map[string]string{
			opsbaseline.EnvMetricsEnabled: "false",
			opsbaseline.EnvMetricsToken:   token32,
		})
		resp, _ := get(t, client, "http://"+a.Addr()+"/metrics", map[string]string{"Authorization": "Bearer " + token32})
		if resp.StatusCode != 404 {
			t.Fatalf("expected 404, got %d", resp.StatusCode)
		}
	})
	t.Run("token required", func(t *testing.T) {
		a, _, _, buf := setupApp(t, map[string]string{opsbaseline.EnvMetricsToken: token32})
		url := "http://" + a.Addr() + "/metrics"
		for _, header := range []map[string]string{nil, {"Authorization": "Bearer wrong"}, {"Authorization": token32}} {
			resp, body := get(t, client, url, header)
			if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != `Bearer realm="containix"` ||
				!strings.Contains(resp.Header.Get("Content-Type"), "text/plain") || strings.Contains(body, `"code"`) {
				t.Fatalf("expected plain-text 401, got %d %q headers=%v", resp.StatusCode, body, resp.Header)
			}
			if resp.Header.Get("X-Request-Id") == "" {
				t.Fatal("missing X-Request-Id on 401")
			}
		}
		resp, body := get(t, client, url, map[string]string{"Authorization": "Bearer " + token32})
		if resp.StatusCode != 200 || !strings.Contains(body, "containix_build_info") ||
			!strings.Contains(resp.Header.Get("Content-Type"), "text/plain; version=0.0.4") {
			t.Fatalf("metrics 200 failed: %d %q %v", resp.StatusCode, body, resp.Header)
		}
		if strings.Contains(buf.String(), token32) {
			t.Fatal("token leaked into logs")
		}
	})
}

func TestPprofDefaultOffAndTokenProtection(t *testing.T) {
	client := &http.Client{Timeout: 5 * time.Second}
	t.Run("default off", func(t *testing.T) {
		a, _, _, _ := setupApp(t, nil)
		resp, _ := get(t, client, "http://"+a.Addr()+"/debug/pprof/", nil)
		if resp.StatusCode != 404 {
			t.Fatalf("expected 404, got %d", resp.StatusCode)
		}
	})
	t.Run("enabled", func(t *testing.T) {
		a, _, _, _ := setupApp(t, map[string]string{
			opsbaseline.EnvPprofEnabled: "true",
			opsbaseline.EnvPprofToken:   token32,
		})
		base := "http://" + a.Addr() + "/debug/pprof/"
		resp, _ := get(t, client, base, nil)
		if resp.StatusCode != 401 {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}
		auth := map[string]string{"Authorization": "Bearer " + token32}
		for _, path := range []string{"/debug/pprof/", "/debug/pprof/heap", "/debug/pprof/cmdline"} {
			resp, _ = get(t, client, "http://"+a.Addr()+path, auth)
			if resp.StatusCode != 200 {
				t.Fatalf("%s: expected 200, got %d", path, resp.StatusCode)
			}
		}
		resp, _ = get(t, client, "http://"+a.Addr()+"/debug/pprof/unknown", auth)
		if resp.StatusCode != 404 {
			t.Fatalf("unknown profile: expected 404, got %d", resp.StatusCode)
		}
		req, _ := http.NewRequest(http.MethodPost, base, nil)
		req.Header.Set("Authorization", "Bearer "+token32)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST pprof: expected 405, got %d", resp.StatusCode)
		}
	})
	t.Run("enabled without token fails config", func(t *testing.T) {
		_, err := config.LoadFromEnviron([]string{
			opsbaseline.EnvDataDir + "=" + t.TempDir(),
			opsbaseline.EnvPprofEnabled + "=true",
		})
		if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvPprofToken) {
			t.Fatalf("expected PPROF_TOKEN error, got %v", err)
		}
	})
}

func TestGracefulShutdownAndLogs(t *testing.T) {
	a, cancel, wait, buf := setupApp(t, map[string]string{
		opsbaseline.EnvRole:         "worker",
		opsbaseline.EnvMetricsToken: token32,
	})
	addr := a.Addr()
	client := &http.Client{Timeout: 2 * time.Second}
	resp, _ := get(t, client, "http://"+addr+"/health", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("unexpected /health: %d", resp.StatusCode)
	}
	cancel()
	if err := wait(); err != nil {
		t.Fatalf("graceful shutdown: %v", err)
	}
	logs := buf.String()
	for _, want := range []string{`"service":"containix"`, `"role":"worker"`, `"event":"worker.start"`, `"event":"server.shutdown_complete"`, `"time":"2026-`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("missing %q in logs: %s", want, logs)
		}
	}
	firstLine := strings.SplitN(logs, "\n", 2)[0]
	if !strings.Contains(firstLine, `"time":"`) || !strings.Contains(strings.SplitN(firstLine, `"`, 6)[3], "Z") {
		t.Fatalf("expected UTC RFC3339 timestamp in log: %s", firstLine)
	}
	if strings.Contains(logs, token32) {
		t.Fatal("secret token leaked in logs")
	}
	if _, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		t.Fatal("listener still accepts connections after shutdown")
	}
}

func TestBuiltInTLS(t *testing.T) {
	certFile, keyFile := generateCert(t)
	a, _, _, _ := setupApp(t, map[string]string{
		opsbaseline.EnvTLSEnabled:    "true",
		opsbaseline.EnvTLSCertFile:   certFile,
		opsbaseline.EnvTLSKeyFile:    keyFile,
		opsbaseline.EnvTLSMinVersion: "1.3",
	})
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, // 测试自签证书
		}},
	}
	resp, body := get(t, client, "https://"+a.Addr()+"/health", nil)
	if resp.StatusCode != 200 || body != "ok\n" {
		t.Fatalf("tls /health: %d %q", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %+v", resp.TLS)
	}
	plain := &http.Client{Timeout: 2 * time.Second}
	plainResp, err := plain.Get("http://" + a.Addr() + "/health")
	if err == nil {
		_ = plainResp.Body.Close()
		if plainResp.StatusCode < 400 {
			t.Fatalf("expected plain HTTP to be rejected, got %d", plainResp.StatusCode)
		}
	}
	// 服务端最低 TLS 1.3，TLS 1.2 客户端必须被拒绝。
	tls12 := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MaxVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // 测试自签证书
		}},
	}
	if resp12, err := tls12.Get("https://" + a.Addr() + "/health"); err == nil {
		_ = resp12.Body.Close()
		t.Fatalf("expected TLS 1.2 client to be rejected, got %d", resp12.StatusCode)
	}
}

func TestStartWaitReleasesConfigLockWithoutFDLeak(t *testing.T) {
	dataDir := t.TempDir()
	vars := []string{
		opsbaseline.EnvDataDir + "=" + dataDir,
		opsbaseline.EnvAddr + "=127.0.0.1:0",
		opsbaseline.EnvWorkerAddr + "=127.0.0.1:0",
	}
	lockPath := filepath.Join(dataDir, "containix.lock")
	// Linux 使用 /proc/self/fd（readlink 可精确识别锁文件描述符）；
	// macOS 仅有 /dev/fd 设备克隆，改用 flock 独占重入与监听拨号验证资源释放。
	fdRoot := "/dev/fd"
	if _, err := os.Stat("/proc/self/fd"); err == nil {
		fdRoot = "/proc/self/fd"
	}
	openFDs := func() int {
		entries, err := os.ReadDir(fdRoot)
		if err != nil {
			t.Skipf("cannot inspect %s: %v", fdRoot, err)
		}
		return len(entries)
	}
	resolvedLock := lockPath
	if p, err := filepath.EvalSymlinks(dataDir); err == nil {
		resolvedLock = filepath.Join(p, "containix.lock")
	}
	openLockFDs := func() int {
		if fdRoot != "/proc/self/fd" {
			return -1
		}
		entries, err := os.ReadDir(fdRoot)
		if err != nil {
			return -1
		}
		count := 0
		for _, e := range entries {
			target, err := os.Readlink(filepath.Join(fdRoot, e.Name()))
			if err == nil {
				target = filepath.Clean(target)
				if target == lockPath || target == resolvedLock {
					count++
				}
			}
		}
		return count
	}
	// Linux 下按 socket inode 精确核对监听套接字已关闭，避免端口被其他进程复用时拨号断言误判。
	openSocketInodes := func() map[string]bool {
		out := make(map[string]bool)
		if fdRoot != "/proc/self/fd" {
			return out
		}
		entries, err := os.ReadDir(fdRoot)
		if err != nil {
			return out
		}
		for _, e := range entries {
			target, err := os.Readlink(filepath.Join(fdRoot, e.Name()))
			if err == nil && strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				out[target] = true
			}
		}
		return out
	}
	runCycle := func(t *testing.T, assertClosed bool) {
		t.Helper()
		cfg, err := config.LoadFromEnviron(vars)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if assertClosed && openLockFDs() >= 0 && openLockFDs() != 1 {
			t.Fatalf("expected exactly one open lock fd after load, got %d", openLockFDs())
		}
		a, err := app.New(cfg, app.NewLogger(io.Discard, cfg.LogLevel, cfg.Role), appTestOptions()...)
		if err != nil {
			t.Fatalf("new: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := a.Start(); err != nil {
			cancel()
			t.Fatalf("start: %v", err)
		}
		addr := a.Addr()
		socketsBefore := openSocketInodes()
		cancel()
		if err := a.Wait(ctx); err != nil {
			t.Fatalf("wait: %v", err)
		}
		if assertClosed {
			// 不手动调用 cfg.Close()：Start/Wait 路径自身必须释放 SQLite 锁与监听套接字。
			if n := openLockFDs(); n > 0 {
				t.Fatalf("lock fd not closed after Wait: %d", n)
			}
			if len(socketsBefore) > 0 {
				socketsAfter := openSocketInodes()
				closed := false
				for inode := range socketsBefore {
					if !socketsAfter[inode] {
						closed = true
						break
					}
				}
				if !closed {
					t.Fatalf("listener socket fd for %s still open after Wait", addr)
				}
			}
			conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("listener %s still accepts connections after Wait", addr)
			}
		}
		// 验证锁已释放且可再次加载；probe 必须立即关闭以免测试自身泄漏。
		probe, err := config.LoadFromEnviron(vars)
		if err != nil {
			t.Fatalf("lock not released after Wait: %v", err)
		}
		if err := probe.Close(); err != nil {
			t.Fatalf("close probe: %v", err)
		}
	}
	// 预热一次并执行全部资源释放断言，避免把 Go runtime/标准库首次 socket/random
	// 操作产生的惰性 fd（Linux netpoller epoll/eventfd 等）误判为 Start/Wait 的泄漏。
	runCycle(t, true)
	before := openFDs()
	for i := 0; i < 5; i++ {
		runCycle(t, true)
	}
	if after := openFDs(); after > before+1 {
		t.Fatalf("fd growth across 5 Start/Wait cycles after warm-up: before=%d after=%d", before, after)
	}
}

func TestRunFromEnvInvalidConfig(t *testing.T) {
	t.Setenv(opsbaseline.EnvDataDir, t.TempDir())
	t.Setenv(opsbaseline.EnvRole, "invalid")
	err := app.RunFromEnv(context.Background())
	if err == nil || !strings.Contains(err.Error(), opsbaseline.EnvRole) {
		t.Fatalf("expected config error, got %v", err)
	}
}

func generateCert(t *testing.T) (string, string) {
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
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
