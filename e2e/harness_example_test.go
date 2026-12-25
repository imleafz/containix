package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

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
		WithFakeK8s(fakek8s.WithToken("seed-token")),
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
