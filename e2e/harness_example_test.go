package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/testutil/fakedocker"
	"github.com/imleafz/containix/internal/testutil/fakehelm"
	"github.com/imleafz/containix/internal/testutil/fakek8s"
)

// TestHarnessFakesAndSeedExample 是 #47 提供的 harness 示例：组合真实测试 server、
// SQLite Store、假 Docker/K8s/Helm 与 Seed 扩展点，并用统一浏览器断言页面健康。
// 下游 #151 等关键 E2E 流程按同样模式扩展种子数据与页面操作。
func TestHarnessFakesAndSeedExample(t *testing.T) {
	requireE2E(t)
	f := NewAppFixture(t,
		WithFixtureStore(),
		WithFakeDocker(fakedocker.WithImages(
			fakedocker.Image{ID: "sha256:1111111111111111111111111111111111111111111111111111111111111111", RepoTags: []string{"nginx:latest"}},
		)),
		WithFakeK8sAuth("seed-token"),
		WithFakeHelm(),
		WithFixtureSeed(func(ctx context.Context, f *Fixture) error {
			// 通过假服务真实 API 写入种子对象（不依赖尚未存在的业务模型/表）。
			dockerBody := []byte(`{"Image":"nginx:latest"}`)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.DockerURL+"/containers/create?name=seeded", bytes.NewReader(dockerBody))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return err
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusCreated {
				return &seedError{msg: "fake docker create status " + resp.Status}
			}
			cm := []byte(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"seed-cm"},"data":{"k":"v"}}`)
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, f.K8sURL+"/api/v1/namespaces/default/configmaps", bytes.NewReader(cm))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer seed-token")
			resp2, err := http.DefaultClient.Do(req)
			if err != nil {
				return err
			}
			defer func() { _ = resp2.Body.Close() }()
			if resp2.StatusCode != http.StatusCreated {
				return &seedError{msg: "fake k8s create status " + resp2.Status}
			}
			f.Helm.On([]string{"version"}, fakehelm.Response{Stdout: fakehelm.VersionShort("")})
			return nil
		}),
	)

	if f.Store == nil || f.Docker == nil || f.K8s == nil || f.Helm == nil {
		t.Fatalf("fixture fakes/store not wired: store=%v docker=%v k8s=%v helm=%v", f.Store != nil, f.Docker != nil, f.K8s != nil, f.Helm != nil)
	}
	if f.DockerURL == "" || f.K8sURL == "" || len(f.Kubeconfig) == 0 {
		t.Fatalf("fake endpoints/kubeconfig missing: docker=%q k8s=%q kubeconfig=%d", f.DockerURL, f.K8sURL, len(f.Kubeconfig))
	}

	// Fixture.Kubeconfig 必须与 WithFakeK8sAuth 的 token 一致且可直接访问假 apiserver。
	kcServer, kcToken := kubeconfigServerToken(t, f.Kubeconfig)
	if kcServer != f.K8sURL || kcToken != "seed-token" {
		t.Fatalf("fixture kubeconfig mismatch: server=%q token=%q", kcServer, kcToken)
	}
	kcReq, _ := http.NewRequest(http.MethodGet, kcServer+"/version", nil)
	kcReq.Header.Set("Authorization", "Bearer "+kcToken)
	kcResp, err := http.DefaultClient.Do(kcReq)
	if err != nil || kcResp.StatusCode != 200 {
		t.Fatalf("kubeconfig access to fake k8s failed: status=%v err=%v", kcResp, err)
	}
	_ = kcResp.Body.Close()
	unauthResp, err := http.Get(f.K8sURL + "/version")
	if err != nil {
		t.Fatalf("unauthenticated k8s request: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("fake k8s auth not enforced without kubeconfig token: %d", unauthResp.StatusCode)
	}

	// Store 注入后 /ready 应通过（真实 SQLite 临时库 + 存储写探测）。
	resp, err := f.Client.Get(f.URL + "/ready")
	if err != nil {
		t.Fatalf("GET /ready: %v", err)
	}
	readyBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/ready = %d body=%s", resp.StatusCode, readyBody)
	}

	// 种子调用已通过假 Docker/K8s API 生效。
	dockerResp, err := http.Get(f.DockerURL + "/containers/json?all=1")
	if err != nil {
		t.Fatalf("fake docker list: %v", err)
	}
	dockerList, _ := io.ReadAll(dockerResp.Body)
	_ = dockerResp.Body.Close()
	if !strings.Contains(string(dockerList), `"/seeded"`) {
		t.Fatalf("fake docker seeded container missing: %s", dockerList)
	}
	k8sReq, _ := http.NewRequest(http.MethodGet, f.K8sURL+"/api/v1/namespaces/default/configmaps/seed-cm", nil)
	k8sReq.Header.Set("Authorization", "Bearer seed-token")
	k8sResp, err := http.DefaultClient.Do(k8sReq)
	if err != nil {
		t.Fatalf("fake k8s get: %v", err)
	}
	k8sBody, _ := io.ReadAll(k8sResp.Body)
	_ = k8sResp.Body.Close()
	var cm struct {
		Kind     string            `json:"kind"`
		Metadata map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal(k8sBody, &cm); err != nil || k8sResp.StatusCode != 200 || cm.Kind != "ConfigMap" || cm.Metadata["name"] != "seed-cm" {
		t.Fatalf("fake k8s seeded configmap = %d %s err=%v", k8sResp.StatusCode, k8sBody, err)
	}
	helmRes, err := f.Helm.Run(context.Background(), fakehelm.Command{Name: "helm", Args: []string{"version", "--short"}})
	if err != nil || string(helmRes.Stdout) != fakehelm.VersionShort("") {
		t.Fatalf("fake helm runner = %+v err=%v", helmRes, err)
	}

	// 浏览器：使用统一 harness 打开首页并断言无 CSP/控制台/网络错误。
	b := NewBrowser(t)
	b.Navigate(f.URL + "/")
	b.WaitVisible("h1")
	if title := b.EvalString("document.title"); !strings.Contains(title, "Containix") {
		t.Fatalf("unexpected title %q", title)
	}
	b.Screenshot("harness-example")
	b.AssertNoProblems()
}

type seedError struct{ msg string }

func (e *seedError) Error() string { return e.msg }

// kubeconfigServerToken 从测试生成的 kubeconfig 中提取 server 与 token（最小解析，
// 避免为测试引入 YAML 依赖）。
func kubeconfigServerToken(t testing.TB, data []byte) (string, string) {
	t.Helper()
	var server, token string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "server: ") {
			server = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "server: ")), `"`)
		}
		if strings.HasPrefix(trimmed, "token: ") {
			token = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "token: ")), `"`)
		}
	}
	if server == "" || token == "" {
		t.Fatalf("kubeconfig missing server/token:\n%s", data)
	}
	return server, token
}

// TestFixtureKubeconfigAndRoutes 在无 Chrome 下验证夹具的 Kubeconfig/token 同步、
// WithFixtureRoutes 注册自定义路由、WithFixtureSeed 钩子（含超时）与 WithFixtureStore。
func TestFixtureKubeconfigAndRoutes(t *testing.T) {
	seeded := false
	f := NewAppFixture(t,
		WithSyntheticAssets(),
		WithFixtureStore(),
		WithFakeK8sAuth("fixture-token"),
		WithFixtureSeedTimeout(5*time.Second),
		WithFixtureRoutes(func(f *Fixture, reg *httpx.Registry) error {
			meta := httpx.RouteMeta{
				ID:          "api.test.fixture",
				OperationID: "getFixtureTest",
				Method:      http.MethodGet,
				Path:        "/api/v1/test-fixture",
				Surface:     httpx.MetaSurfaceAPI,
				Auth:        httpx.MetaAuthPublic,
				Module:      "",
				Permission:  "",
				Scope:       httpx.MetaScopeNone,
				CSRF:        httpx.MetaCSRFNone,
				Elevation:   httpx.MetaElevationNone,
				Audit:       []string{httpx.AuditTokenNone},
				RateLimit:   httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone,
				Idempotency: httpx.MetaIdempotencyNone,
			}
			return reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Fixture-K8s", fmt.Sprintf("%t", f.K8s != nil))
				_, _ = io.WriteString(w, `{"fixture":true}`)
			}))
		}),
		WithFixtureSeed(func(ctx context.Context, f *Fixture) error {
			if f.K8s == nil || f.Store == nil {
				return &seedError{msg: "fixture dependencies not ready in seed"}
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 6*time.Second {
				return &seedError{msg: "seed context missing WithFixtureSeedTimeout deadline"}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			seeded = true
			return nil
		}),
	)
	if !seeded {
		t.Fatal("seed hook was not executed")
	}
	server, token := kubeconfigServerToken(t, f.Kubeconfig)
	if server != f.K8sURL || token != "fixture-token" {
		t.Fatalf("kubeconfig = %q token=%q, k8sURL=%q", server, token, f.K8sURL)
	}
	// 用 kubeconfig 中的 token 访问假 apiserver，应 200；不带 token 401。
	reqK, _ := http.NewRequest(http.MethodGet, server+"/api/v1/namespaces", nil)
	reqK.Header.Set("Authorization", "Bearer "+token)
	respK, err := http.DefaultClient.Do(reqK)
	if err != nil || respK.StatusCode != 200 {
		t.Fatalf("kubeconfig-authenticated request failed: resp=%v err=%v", respK, err)
	}
	_ = respK.Body.Close()
	// WithFixtureRoutes 注册的自定义路由可通过 fixture.Client 访问并观察到假服务。
	respRoute, err := f.Client.Get(f.URL + "/api/v1/test-fixture")
	if err != nil {
		t.Fatalf("GET custom route: %v", err)
	}
	routeBody, _ := io.ReadAll(respRoute.Body)
	_ = respRoute.Body.Close()
	if respRoute.StatusCode != 200 || respRoute.Header.Get("X-Fixture-K8s") != "true" || !strings.Contains(string(routeBody), `"fixture":true`) {
		t.Fatalf("custom route response = %d header=%q body=%s", respRoute.StatusCode, respRoute.Header.Get("X-Fixture-K8s"), routeBody)
	}
	// WithFixtureKubeconfig 覆盖 kubeconfig 选项（namespace/CA 等）且保持 token 可用。
	f2 := NewAppFixture(t,
		WithSyntheticAssets(),
		WithFakeK8sAuth("second-token"),
		WithFixtureKubeconfig(fakek8s.KubeconfigOptions{Token: "second-token", Namespace: "team-b", CA: []byte("fake-ca-pem")}),
	)
	server2, token2 := kubeconfigServerToken(t, f2.Kubeconfig)
	if server2 != f2.K8sURL || token2 != "second-token" || !strings.Contains(string(f2.Kubeconfig), `namespace: "team-b"`) {
		t.Fatalf("custom fixture kubeconfig mismatch: server=%q token=%q\n%s", server2, token2, f2.Kubeconfig)
	}
	wantCA := base64.StdEncoding.EncodeToString([]byte("fake-ca-pem"))
	if !strings.Contains(string(f2.Kubeconfig), `certificate-authority-data: "`+wantCA+`"`) {
		t.Fatalf("custom fixture kubeconfig CA not passed through:\n%s", f2.Kubeconfig)
	}
	// Store 注入后 /ready 可用。
	readyResp, err := f.Client.Get(f.URL + "/ready")
	if err != nil || readyResp.StatusCode != 200 {
		t.Fatalf("/ready with store = %v err=%v", readyResp, err)
	}
	_ = readyResp.Body.Close()
}
