package fakek8s

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func jsonBody(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

func req(t *testing.T, client *http.Client, method, rawURL string, body []byte, headers ...map[string]string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	r, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, hm := range headers {
		for k, v := range hm {
			r.Header.Set(k, v)
		}
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, data
}

func decodeMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode JSON %q: %v", data, err)
	}
	return out
}

func metaString(obj map[string]any, key string) string {
	meta, _ := obj["metadata"].(map[string]any)
	v, _ := meta[key].(string)
	return v
}

func statusOf(t *testing.T, data []byte) (string, string, float64) {
	t.Helper()
	doc := decodeMap(t, data)
	reason, _ := doc["reason"].(string)
	message, _ := doc["message"].(string)
	code, _ := doc["code"].(float64)
	if doc["kind"] != "Status" || doc["status"] != "Failure" {
		t.Fatalf("not a failure Status: %v", doc)
	}
	return reason, message, code
}

func TestDiscoveryVersionOpenAPIAndHealth(t *testing.T) {
	s := New(WithVersion("v1.35.0"))
	srv := s.ServeTCP(t)
	client := srv.Client()

	_, body := req(t, client, http.MethodGet, srv.URL+"/version", nil)
	ver := decodeMap(t, body)
	if ver["major"] != "1" || ver["minor"] != "35" || ver["gitVersion"] != "v1.35.0" {
		t.Fatalf("version = %v", ver)
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/api", nil)
	if doc := decodeMap(t, body); doc["kind"] != "APIVersions" {
		t.Fatalf("/api = %v", doc)
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/api/v1", nil)
	core := decodeMap(t, body)
	if core["kind"] != "APIResourceList" || core["groupVersion"] != "v1" {
		t.Fatalf("/api/v1 = %v", core)
	}
	names := map[string]bool{}
	for _, item := range core["resources"].([]any) {
		res := item.(map[string]any)
		name := res["name"].(string)
		names[name] = true
		if name == "pods" && (res["namespaced"] != true || res["kind"] != "Pod") {
			t.Fatalf("pods discovery wrong: %v", res)
		}
	}
	for _, want := range []string{"namespaces", "namespaces/status", "pods", "pods/status", "pods/log", "pods/exec", "services", "configmaps", "secrets", "persistentvolumes"} {
		if !names[want] {
			t.Fatalf("core discovery missing %q", want)
		}
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/apis", nil)
	groupList := decodeMap(t, body)
	if groupList["kind"] != "APIGroupList" || len(groupList["groups"].([]any)) != 4 {
		t.Fatalf("/apis = %v", groupList)
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/apis/apps", nil)
	if g := decodeMap(t, body); g["kind"] != "APIGroup" || g["name"] != "apps" {
		t.Fatalf("/apis/apps = %v", g)
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/apis/apps/v1", nil)
	apps := decodeMap(t, body)
	appsNames := map[string]bool{}
	for _, item := range apps["resources"].([]any) {
		appsNames[item.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"deployments", "deployments/status", "deployments/scale", "statefulsets", "daemonsets"} {
		if !appsNames[want] {
			t.Fatalf("apps discovery missing %q", want)
		}
	}
	for _, path := range []string{"/apis/batch/v1", "/apis/networking.k8s.io/v1", "/apis/rbac.authorization.k8s.io/v1"} {
		resp, _ := req(t, client, http.MethodGet, srv.URL+path, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("%s status = %d", path, resp.StatusCode)
		}
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/openapi/v2", nil)
	if doc := decodeMap(t, body); doc["swagger"] != "2.0" {
		t.Fatalf("openapi v2 = %v", doc)
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/openapi/v3", nil)
	if doc := decodeMap(t, body); doc["paths"] == nil {
		t.Fatalf("openapi v3 = %v", doc)
	}
	for _, path := range []string{"/healthz", "/livez", "/readyz"} {
		resp, b := req(t, client, http.MethodGet, srv.URL+path, nil)
		if resp.StatusCode != 200 || string(b) != "ok" {
			t.Fatalf("%s = %d %q", path, resp.StatusCode, b)
		}
	}
	resp, body := req(t, client, http.MethodGet, srv.URL+"/apis/missing/v1", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("unknown group status = %d", resp.StatusCode)
	}
	reason, _, _ := statusOf(t, body)
	if reason != "NotFound" {
		t.Fatalf("unknown group reason = %q", reason)
	}
	resp, _ = req(t, client, http.MethodPost, srv.URL+"/version", nil)
	if resp.StatusCode != 405 {
		t.Fatalf("POST /version = %d", resp.StatusCode)
	}
}

func TestNamespaceScopedCRUDListSelectorsAndDryRun(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()

	// 默认命名空间。
	_, body := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces", nil)
	list := decodeMap(t, body)
	if list["kind"] != "NamespaceList" || len(list["items"].([]any)) != 2 {
		t.Fatalf("default namespaces = %v", list)
	}

	create := func(ns, name string, labels map[string]any) (map[string]any, int) {
		t.Helper()
		obj := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": name, "labels": labels},
			"data":       map[string]any{"k": "v"},
		}
		resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/"+ns+"/configmaps", jsonBody(t, obj))
		var out map[string]any
		if len(body) > 0 {
			_ = json.Unmarshal(body, &out)
		}
		return out, resp.StatusCode
	}
	created, code := create("default", "cfg", map[string]any{"app": "demo", "tier": "web"})
	if code != 201 || created["kind"] != "ConfigMap" || created["apiVersion"] != "v1" {
		t.Fatalf("create configmap = %d %v", code, created)
	}
	uid := metaString(created, "uid")
	rv1 := metaString(created, "resourceVersion")
	if uid == "" || rv1 == "" || metaString(created, "creationTimestamp") == "" || metaString(created, "namespace") != "default" {
		t.Fatalf("created metadata incomplete: %v", created["metadata"])
	}
	// 重名 409。
	resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", jsonBody(t, map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "cfg"},
	}))
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate create = %d", resp.StatusCode)
	}
	if reason, msg, _ := statusOf(t, body); reason != "AlreadyExists" || !strings.Contains(msg, `configmaps "cfg" already exists`) {
		t.Fatalf("duplicate status = %q %q", reason, msg)
	}
	// namespace 不匹配 400；缺少 name 422；generateName。
	resp, _ = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", jsonBody(t, map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "x", "namespace": "other"},
	}))
	if resp.StatusCode != 400 {
		t.Fatalf("namespace mismatch = %d", resp.StatusCode)
	}
	resp, body = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", jsonBody(t, map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{},
	}))
	if resp.StatusCode != 422 {
		t.Fatalf("missing name = %d", resp.StatusCode)
	}
	if reason, _, _ := statusOf(t, body); reason != "Invalid" {
		t.Fatalf("missing name reason = %q", reason)
	}
	generated, code := func() (map[string]any, int) {
		resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", jsonBody(t, map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"generateName": "gen-"},
		}))
		var out map[string]any
		_ = json.Unmarshal(body, &out)
		return out, resp.StatusCode
	}()
	if code != 201 || !strings.HasPrefix(metaString(generated, "name"), "gen-") {
		t.Fatalf("generateName = %d %v", code, generated)
	}
	// kind/apiVersion 不匹配 400。
	resp, _ = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", jsonBody(t, map[string]any{
		"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": "bad"},
	}))
	if resp.StatusCode != 400 {
		t.Fatalf("kind mismatch = %d", resp.StatusCode)
	}
	// 坏 JSON 400。
	resp, _ = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", []byte("{bad"))
	if resp.StatusCode != 400 {
		t.Fatalf("bad JSON = %d", resp.StatusCode)
	}

	// GET / 404。
	_, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/cfg", nil)
	got := decodeMap(t, body)
	if got["kind"] != "ConfigMap" || metaString(got, "resourceVersion") != rv1 {
		t.Fatalf("get configmap = %v", got)
	}
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/missing", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("missing get = %d", resp.StatusCode)
	}
	if reason, msg, codeVal := statusOf(t, body); reason != "NotFound" || msg != `configmaps "missing" not found` || codeVal != 404 {
		t.Fatalf("missing status = %q %q %v", reason, msg, codeVal)
	}

	// 列表与选择器。
	_, _ = create("other", "cfg-other", map[string]any{"app": "demo", "tier": "api"})
	_, _ = create("default", "cfg-clean", map[string]any{"app": "cleanup"})
	expectList := func(path, query string, want int) []any {
		t.Helper()
		u := srv.URL + path
		if query != "" {
			u += "?" + query
		}
		resp, body := req(t, client, http.MethodGet, u, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("list %s = %d body=%s", u, resp.StatusCode, body)
		}
		doc := decodeMap(t, body)
		items, _ := doc["items"].([]any)
		if len(items) != want {
			t.Fatalf("list %s items = %d, want %d (%v)", u, len(items), want, items)
		}
		return items
	}
	expectList("/api/v1/namespaces/default/configmaps", "", 3)
	expectList("/api/v1/namespaces/default/configmaps", "labelSelector="+url.QueryEscape("app=demo"), 1)
	expectList("/api/v1/namespaces/default/configmaps", "labelSelector="+url.QueryEscape("app!=demo"), 2)
	expectList("/api/v1/namespaces/default/configmaps", "labelSelector="+url.QueryEscape("app in (demo,other)"), 1)
	expectList("/api/v1/namespaces/default/configmaps", "labelSelector="+url.QueryEscape("env notin (prod)"), 3)
	expectList("/api/v1/namespaces/default/configmaps", "labelSelector="+url.QueryEscape("tier"), 1)
	expectList("/api/v1/namespaces/default/configmaps", "labelSelector="+url.QueryEscape("!tier"), 2)
	expectList("/api/v1/namespaces/default/configmaps", "fieldSelector="+url.QueryEscape("metadata.name=cfg"), 1)
	expectList("/api/v1/namespaces/default/configmaps", "fieldSelector="+url.QueryEscape("metadata.name!=cfg"), 2)
	expectList("/api/v1/namespaces/default/configmaps", "labelSelector="+url.QueryEscape("app=demo")+"&fieldSelector="+url.QueryEscape("metadata.name=cfg-other"), 0)
	expectList("/api/v1/configmaps", "labelSelector="+url.QueryEscape("app=demo"), 2)
	expectList("/api/v1/configmaps", "", 4)
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps?labelSelector="+url.QueryEscape("app in ("), nil)
	if resp.StatusCode != 400 {
		t.Fatalf("invalid label selector = %d", resp.StatusCode)
	}

	// PUT 更新：resourceVersion 递增、冲突 409。
	got["data"] = map[string]any{"k": "v2"}
	resp, body = req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/configmaps/cfg", jsonBody(t, got))
	if resp.StatusCode != 200 {
		t.Fatalf("update = %d body=%s", resp.StatusCode, body)
	}
	updated := decodeMap(t, body)
	rv2 := metaString(updated, "resourceVersion")
	if rv2 == rv1 || updated["data"].(map[string]any)["k"] != "v2" || metaString(updated, "uid") != uid {
		t.Fatalf("updated = %v", updated)
	}
	// 旧 RV 冲突。
	stale := decodeMap(t, jsonBody(t, updated))
	staleMeta := stale["metadata"].(map[string]any)
	staleMeta["resourceVersion"] = rv1
	resp, body = req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/configmaps/cfg", jsonBody(t, stale))
	if resp.StatusCode != 409 {
		t.Fatalf("stale update = %d", resp.StatusCode)
	}
	if reason, _, _ := statusOf(t, body); reason != "Conflict" {
		t.Fatalf("stale update reason = %q", reason)
	}

	// dryRun=All 不落库、不改变对象。
	resp, body = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps?dryRun=All", jsonBody(t, map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "dry"},
	}))
	if resp.StatusCode != 201 {
		t.Fatalf("dryRun create = %d", resp.StatusCode)
	}
	_ = body
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/dry", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("dryRun create persisted: %d", resp.StatusCode)
	}
	expectList("/api/v1/namespaces/default/configmaps", "", 3)

	// DELETE 与 deletecollection。
	resp, body = req(t, client, http.MethodDelete, srv.URL+"/api/v1/namespaces/default/configmaps/cfg?dryRun=All", nil)
	if resp.StatusCode != 200 || decodeMap(t, body)["data"] == nil {
		t.Fatalf("dryRun delete = %d", resp.StatusCode)
	}
	expectList("/api/v1/namespaces/default/configmaps", "", 3)
	resp, _ = req(t, client, http.MethodDelete, srv.URL+"/api/v1/namespaces/default/configmaps/cfg", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete = %d", resp.StatusCode)
	}
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/cfg", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("get deleted = %d", resp.StatusCode)
	}
	_ = body
	resp, _ = req(t, client, http.MethodDelete, srv.URL+"/api/v1/namespaces/default/configmaps/cfg", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("delete missing = %d", resp.StatusCode)
	}
	resp, body = req(t, client, http.MethodDelete, srv.URL+"/api/v1/namespaces/default/configmaps?labelSelector="+url.QueryEscape("app=cleanup"), nil)
	if resp.StatusCode != 200 || decodeMap(t, body)["status"] != "Success" {
		t.Fatalf("deletecollection = %d %s", resp.StatusCode, body)
	}
	expectList("/api/v1/namespaces/default/configmaps", "", 1) // generateName 生成的 gen-*
}

func TestDeploymentStatusScalePatchAndResourceMatrix(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()

	deploy := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":   "web",
			"labels": map[string]any{"app": "web"},
		},
		"spec": map[string]any{
			"replicas": 2,
			"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
		},
	}
	resp, body := req(t, client, http.MethodPost, srv.URL+"/apis/apps/v1/namespaces/default/deployments", jsonBody(t, deploy))
	if resp.StatusCode != 201 {
		t.Fatalf("create deployment = %d %s", resp.StatusCode, body)
	}
	created := decodeMap(t, body)
	if created["metadata"].(map[string]any)["generation"].(float64) != 1 {
		t.Fatalf("generation = %v", created["metadata"])
	}
	// status 子资源更新。
	created["status"] = map[string]any{"readyReplicas": 2}
	resp, body = req(t, client, http.MethodPut, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web/status", jsonBody(t, created))
	if resp.StatusCode != 200 {
		t.Fatalf("status update = %d %s", resp.StatusCode, body)
	}
	withStatus := decodeMap(t, body)
	if withStatus["status"].(map[string]any)["readyReplicas"].(float64) != 2 {
		t.Fatalf("status update wrong: %v", withStatus["status"])
	}
	// 主资源 PUT 忽略 status 修改，并因 spec 变化递增 generation。
	withStatus["status"] = map[string]any{"readyReplicas": 99}
	withStatus["spec"].(map[string]any)["replicas"] = 4
	resp, body = req(t, client, http.MethodPut, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web", jsonBody(t, withStatus))
	if resp.StatusCode != 200 {
		t.Fatalf("update deployment = %d %s", resp.StatusCode, body)
	}
	updated := decodeMap(t, body)
	if updated["status"].(map[string]any)["readyReplicas"].(float64) != 2 {
		t.Fatalf("main PUT overwrote status: %v", updated["status"])
	}
	if updated["metadata"].(map[string]any)["generation"].(float64) != 2 || updated["spec"].(map[string]any)["replicas"].(float64) != 4 {
		t.Fatalf("deployment update generation/spec wrong: %v", updated)
	}
	// scale 子资源 GET/PUT/PATCH。
	_, body = req(t, client, http.MethodGet, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web/scale", nil)
	scale := decodeMap(t, body)
	if scale["kind"] != "Scale" || scale["apiVersion"] != "autoscaling/v1" || scale["spec"].(map[string]any)["replicas"].(float64) != 4 {
		t.Fatalf("scale get = %v", scale)
	}
	scale["spec"].(map[string]any)["replicas"] = 5
	resp, body = req(t, client, http.MethodPut, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web/scale", jsonBody(t, scale))
	if resp.StatusCode != 200 {
		t.Fatalf("scale put = %d %s", resp.StatusCode, body)
	}
	if decodeMap(t, body)["spec"].(map[string]any)["replicas"].(float64) != 5 {
		t.Fatalf("scale put response = %s", body)
	}
	resp, body = req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web/scale", []byte(`{"spec":{"replicas":6}}`), map[string]string{"Content-Type": "application/merge-patch+json"})
	if resp.StatusCode != 200 {
		t.Fatalf("scale patch = %d %s", resp.StatusCode, body)
	}
	if decodeMap(t, body)["spec"].(map[string]any)["replicas"].(float64) != 6 {
		t.Fatalf("scale patch response = %s", body)
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web", nil)
	finalDeploy := decodeMap(t, body)
	if finalDeploy["spec"].(map[string]any)["replicas"].(float64) != 6 || finalDeploy["metadata"].(map[string]any)["generation"].(float64) != 4 {
		t.Fatalf("deployment after scale = %v", finalDeploy)
	}
	// merge patch 主资源。
	resp, body = req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web", []byte(`{"metadata":{"labels":{"tier":"front"}}}`), map[string]string{"Content-Type": "application/merge-patch+json"})
	if resp.StatusCode != 200 {
		t.Fatalf("merge patch = %d %s", resp.StatusCode, body)
	}
	patched := decodeMap(t, body)
	if patched["metadata"].(map[string]any)["labels"].(map[string]any)["tier"] != "front" || patched["spec"].(map[string]any)["replicas"].(float64) != 6 {
		t.Fatalf("merge patch result = %v", patched)
	}
	// JSON patch 添加 annotation。
	resp, body = req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web",
		[]byte(`[{"op":"add","path":"/metadata/annotations","value":{"note":"patched"}}]`),
		map[string]string{"Content-Type": "application/json-patch+json"})
	if resp.StatusCode != 200 {
		t.Fatalf("json patch = %d %s", resp.StatusCode, body)
	}
	patched = decodeMap(t, body)
	if patched["metadata"].(map[string]any)["annotations"].(map[string]any)["note"] != "patched" {
		t.Fatalf("json patch annotations = %v", patched["metadata"])
	}
	// 不支持的 patch content type 415。
	resp, _ = req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web", []byte(`{}`), map[string]string{"Content-Type": "application/xml"})
	if resp.StatusCode != 415 {
		t.Fatalf("unsupported patch = %d", resp.StatusCode)
	}
	// status patch 子资源。
	resp, body = req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/web/status", []byte(`{"status":{"readyReplicas":6}}`), map[string]string{"Content-Type": "application/merge-patch+json"})
	if resp.StatusCode != 200 || decodeMap(t, body)["status"].(map[string]any)["readyReplicas"].(float64) != 6 {
		t.Fatalf("status patch = %d %s", resp.StatusCode, body)
	}

	// Pod status 子资源。
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p1"},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx"}}},
	}
	resp, body = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/pods", jsonBody(t, pod))
	if resp.StatusCode != 201 {
		t.Fatalf("create pod = %d %s", resp.StatusCode, body)
	}
	createdPod := decodeMap(t, body)
	resp, body = req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/pods/p1/status", jsonBody(t, map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p1", "resourceVersion": metaString(createdPod, "resourceVersion")},
		"status":   map[string]any{"phase": "Running"},
	}))
	if resp.StatusCode != 200 {
		t.Fatalf("pod status = %d %s", resp.StatusCode, body)
	}
	_, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods?fieldSelector="+url.QueryEscape("status.phase=Running"), nil)
	if items := decodeMap(t, body)["items"].([]any); len(items) != 1 {
		t.Fatalf("pod fieldSelector status.phase items = %d", len(items))
	}

	// 资源矩阵最小 CRUD。
	resources := []struct {
		base      string
		api       string
		kind      string
		name      string
		namespace bool
	}{
		{"/api/v1/namespaces/default/services", "v1", "Service", "svc1", true},
		{"/api/v1/namespaces/default/secrets", "v1", "Secret", "sec1", true},
		{"/apis/batch/v1/namespaces/default/jobs", "batch/v1", "Job", "job1", true},
		{"/apis/batch/v1/namespaces/default/cronjobs", "batch/v1", "CronJob", "cron1", true},
		{"/apis/networking.k8s.io/v1/namespaces/default/ingresses", "networking.k8s.io/v1", "Ingress", "ing1", true},
		{"/apis/apps/v1/namespaces/default/statefulsets", "apps/v1", "StatefulSet", "sts1", true},
		{"/apis/apps/v1/namespaces/default/daemonsets", "apps/v1", "DaemonSet", "ds1", true},
		{"/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles", "rbac.authorization.k8s.io/v1", "Role", "role1", true},
		{"/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings", "rbac.authorization.k8s.io/v1", "RoleBinding", "rb1", true},
		{"/apis/rbac.authorization.k8s.io/v1/clusterroles", "rbac.authorization.k8s.io/v1", "ClusterRole", "cr1", false},
		{"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "crb1", false},
	}
	for _, tc := range resources {
		obj := map[string]any{
			"apiVersion": tc.api, "kind": tc.kind,
			"metadata": map[string]any{"name": tc.name},
		}
		if tc.namespace {
			obj["metadata"].(map[string]any)["namespace"] = "default"
		}
		resp, body := req(t, client, http.MethodPost, srv.URL+tc.base, jsonBody(t, obj))
		if resp.StatusCode != 201 {
			t.Fatalf("create %s = %d %s", tc.kind, resp.StatusCode, body)
		}
		resp, _ = req(t, client, http.MethodGet, srv.URL+tc.base+"/"+tc.name, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("get %s = %d", tc.kind, resp.StatusCode)
		}
		resp, _ = req(t, client, http.MethodDelete, srv.URL+tc.base+"/"+tc.name, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("delete %s = %d", tc.kind, resp.StatusCode)
		}
	}
}

func TestAuthTokenFaultsAndCustomRoutes(t *testing.T) {
	s := New(WithToken("good-token"))
	srv := s.ServeTCP(t)
	client := srv.Client()

	resp, body := req(t, client, http.MethodGet, srv.URL+"/version", nil)
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("unauthenticated = %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if reason, _, _ := statusOf(t, body); reason != "Unauthorized" {
		t.Fatalf("unauthorized reason = %q", reason)
	}
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/version", nil, map[string]string{"Authorization": "Bearer wrong"})
	if resp.StatusCode != 401 {
		t.Fatalf("wrong token = %d", resp.StatusCode)
	}
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/version", nil, map[string]string{"Authorization": "Bearer good-token"})
	if resp.StatusCode != 200 {
		t.Fatalf("good token = %d", resp.StatusCode)
	}
	if rec := s.Requests()[0]; rec.Headers.Get("Authorization") != "" || rec.Path != "/version" {
		// 第一个请求没有 Authorization；审计记录按到达顺序保留。
		t.Fatalf("audit wrong: %+v", rec)
	}

	// faults：FailNext 2 次、延迟、断连、raw/自定义 Status。
	s.FailNext(http.MethodGet, "/api/v1/namespaces/default/configmaps", 2, 403, "Forbidden", `configmaps is forbidden: User "u" cannot list resource`)
	for i := 0; i < 2; i++ {
		resp, body := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps", nil, map[string]string{"Authorization": "Bearer good-token"})
		if resp.StatusCode != 403 {
			t.Fatalf("fault %d status = %d", i, resp.StatusCode)
		}
		if reason, msg, code := statusOf(t, body); reason != "Forbidden" || !strings.Contains(msg, "cannot list") || code != 403 {
			t.Fatalf("fault status body = %q %q %v", reason, msg, code)
		}
	}
	s.Inject(Fault{
		Method:      http.MethodGet,
		PathPrefix:  "/version",
		Status:      418,
		ContentType: "text/plain",
		Headers:     map[string]string{"X-Fault": "yes"},
		Body:        "raw fault",
	})
	resp, body = req(t, client, http.MethodGet, srv.URL+"/version", nil, map[string]string{"Authorization": "Bearer good-token"})
	if resp.StatusCode != 418 || resp.Header.Get("X-Fault") != "yes" || string(body) != "raw fault" {
		t.Fatalf("raw fault = %d %q %q", resp.StatusCode, resp.Header.Get("X-Fault"), body)
	}
	s.ClearFaults()
	start := time.Now()
	s.DelayNext(http.MethodGet, "/version", 1, 100*time.Millisecond)
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/version", nil, map[string]string{"Authorization": "Bearer good-token"})
	if resp.StatusCode != 200 || time.Since(start) < 80*time.Millisecond {
		t.Fatalf("delay fault: status=%d elapsed=%v", resp.StatusCode, time.Since(start))
	}
	noKeep := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	s.DropNext(http.MethodGet, "/version", 1)
	dropReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/version", nil)
	dropReq.Header.Set("Authorization", "Bearer good-token")
	if _, err := noKeep.Do(dropReq); err == nil {
		t.Fatal("expected drop connection error")
	}
	// 自定义路由（仍需鉴权）。
	s.HandleFunc("GET /custom/check", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"custom": true, "path": r.URL.Path})
	})
	resp, body = req(t, client, http.MethodGet, srv.URL+"/custom/check", nil, map[string]string{"Authorization": "Bearer good-token"})
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"custom":true`) {
		t.Fatalf("custom route = %d %s", resp.StatusCode, body)
	}
}

func TestWatchStreamFilterReplayBookmarkAndDisconnect(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()

	createCM := func(ns, name string, labels map[string]any) map[string]any {
		t.Helper()
		resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/"+ns+"/configmaps", jsonBody(t, map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": name, "labels": labels},
		}))
		if resp.StatusCode != 201 {
			t.Fatalf("create %s/%s = %d %s", ns, name, resp.StatusCode, body)
		}
		return decodeMap(t, body)
	}
	// 记录创建前 RV 作为回放起点。
	_, listBody := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps", nil)
	baseRV := decodeMap(t, listBody)["metadata"].(map[string]any)["resourceVersion"].(string)
	createCM("default", "c1", map[string]any{"app": "demo"})
	cm := createCM("default", "c2", map[string]any{"app": "demo"})

	openWatch := func(ctx context.Context, rawURL string) (*http.Response, *json.Decoder) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("watch request: %v", err)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatalf("open watch %s: %v", rawURL, err)
		}
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("watch %s status = %d body=%s", rawURL, resp.StatusCode, b)
		}
		return resp, json.NewDecoder(resp.Body)
	}
	nextEvent := func(t *testing.T, dec *json.Decoder) (WatchEvent, error) {
		t.Helper()
		type result struct {
			ev  WatchEvent
			err error
		}
		ch := make(chan result, 1)
		go func() {
			var ev WatchEvent
			err := dec.Decode(&ev)
			ch <- result{ev: ev, err: err}
		}()
		select {
		case r := <-ch:
			return r.ev, r.err
		case <-time.After(3 * time.Second):
			t.Fatal("timed out reading watch event")
			return WatchEvent{}, nil
		}
	}

	// 带 fieldSelector + timeoutSeconds + allowWatchBookmarks 的 watch。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchURL := srv.URL + "/api/v1/namespaces/default/configmaps?watch=true&fieldSelector=" + url.QueryEscape("metadata.name=watched") + "&allowWatchBookmarks=true&timeoutSeconds=1"
	resp, dec := openWatch(ctx, watchURL)
	if err := s.WaitWatchers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("watch content type = %q", resp.Header.Get("Content-Type"))
	}
	// 不匹配对象：不产生事件。
	createCM("other", "watched-other", nil)
	createCM("default", "watched", map[string]any{"app": "w"})
	ev, err := nextEvent(t, dec)
	if err != nil {
		t.Fatalf("watch ADDED: %v", err)
	}
	if ev.Type != "ADDED" || ev.Object["kind"] != "ConfigMap" || metaString(ev.Object, "name") != "watched" {
		t.Fatalf("watch ADDED event = %+v", ev)
	}
	// 更新下落对象 -> MODIFIED（fieldSelector 仍匹配）。
	// 通过 list 取出对象再 PUT。
	_, one := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/watched", nil)
	obj := decodeMap(t, one)
	obj["data"] = map[string]any{"x": "y"}
	respPut, _ := req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/configmaps/watched", jsonBody(t, obj))
	if respPut.StatusCode != 200 {
		t.Fatalf("update watched = %d", respPut.StatusCode)
	}
	ev, err = nextEvent(t, dec)
	if err != nil || ev.Type != "MODIFIED" {
		t.Fatalf("watch MODIFIED = %+v err=%v", ev, err)
	}
	// 删除 -> DELETED，随后 1s 超时发 BOOKMARK 并关闭。
	_, _ = req(t, client, http.MethodDelete, srv.URL+"/api/v1/namespaces/default/configmaps/watched", nil)
	ev, err = nextEvent(t, dec)
	if err != nil || ev.Type != "DELETED" {
		t.Fatalf("watch DELETED = %+v err=%v", ev, err)
	}
	ev, err = nextEvent(t, dec)
	if err != nil || ev.Type != "BOOKMARK" || metaString(ev.Object, "resourceVersion") == "" {
		t.Fatalf("watch BOOKMARK = %+v err=%v", ev, err)
	}
	if _, err := nextEvent(t, dec); err == nil {
		t.Fatal("watch stream did not end after timeout")
	}
	_ = resp.Body.Close()
	cancel()

	// 历史回放：从 baseRV 之后按 labelSelector=app=demo 精确重放 c1/c2 的 ADDED。
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	replayURL := srv.URL + "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=" + url.QueryEscape(baseRV) + "&labelSelector=" + url.QueryEscape("app=demo")
	resp2, dec2 := openWatch(ctx2, replayURL)
	if err := s.WaitWatchers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"c1", "c2"} {
		ev, err := nextEvent(t, dec2)
		if err != nil {
			t.Fatalf("replay event for %s: %v", want, err)
		}
		if ev.Type != "ADDED" || metaString(ev.Object, "name") != want {
			t.Fatalf("replay event = type %q name %q, want ADDED %q", ev.Type, metaString(ev.Object, "name"), want)
		}
	}
	// 回放后活流继续：新建 c3（同 label）应作为紧随其后的唯一事件接收。
	createCM("default", "c3", map[string]any{"app": "demo"})
	ev, err = nextEvent(t, dec2)
	if err != nil {
		t.Fatalf("live after replay: %v", err)
	}
	if ev.Type != "ADDED" || metaString(ev.Object, "name") != "c3" {
		t.Fatalf("live after replay event = type %q name %q, want ADDED c3", ev.Type, metaString(ev.Object, "name"))
	}
	// DisconnectWatches 断开所有活跃 watch。
	s.DisconnectWatches()
	if _, err := nextEvent(t, dec2); err == nil {
		t.Fatal("watch not disconnected")
	}
	_ = resp2.Body.Close()
	cancel2()
	deadline := time.Now().Add(time.Second)
	for s.WatcherCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if s.WatcherCount() != 0 {
		t.Fatalf("watchers remain after disconnect: %d", s.WatcherCount())
	}

	// resourceVersion=0 快照 + 后续事件：先收到当前对象 ADDED，再等待新事件。
	ctx4, cancel4 := context.WithCancel(context.Background())
	defer cancel4()
	_, dec4 := openWatch(ctx4, srv.URL+"/api/v1/namespaces/default/configmaps?watch=1&resourceVersion=0")
	names := map[string]bool{}
	for len(names) < 3 {
		ev, err := nextEvent(t, dec4)
		if err != nil || ev.Type != "ADDED" {
			t.Fatalf("snapshot(0) event = %+v err=%v", ev, err)
		}
		names[metaString(ev.Object, "name")] = true
	}
	if !names["c1"] || !names["c2"] || !names["c3"] {
		t.Fatalf("snapshot names = %v", names)
	}
	cancel4()

	// 无效参数与未来 resourceVersion（真实 apiserver storage 语义：504 Timeout + Too large resource version）。
	respBad, _ := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=abc", nil)
	if respBad.StatusCode != 400 {
		t.Fatalf("bad watch rv = %d", respBad.StatusCode)
	}
	respNeg, _ := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=-1", nil)
	if respNeg.StatusCode != 400 {
		t.Fatalf("negative watch rv = %d", respNeg.StatusCode)
	}
	futureRV := "999999"
	respFuture, bodyFuture := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps?watch=true&resourceVersion="+futureRV, nil)
	if respFuture.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("future watch rv status = %d body=%s", respFuture.StatusCode, bodyFuture)
	}
	if reason, msg, code := statusOf(t, bodyFuture); reason != "Timeout" || !strings.Contains(msg, "Too large resource version: 999999") || code != 504 {
		t.Fatalf("future rv status = %q %q %v", reason, msg, code)
	}
	futureDoc := decodeMap(t, bodyFuture)
	details, _ := futureDoc["details"].(map[string]any)
	causes, _ := details["causes"].([]any)
	if len(causes) != 1 {
		t.Fatalf("future rv details.causes = %v", futureDoc["details"])
	}
	if cause, _ := causes[0].(map[string]any); cause["reason"] != "ResourceVersionTooLarge" || cause["message"] != "Too large resource version" {
		t.Fatalf("future rv cause = %v", causes[0])
	}
	_ = cm
}

// TestWatchSelectorTransitionSynthesizesDeleted 验证带选择器的 live watch
// 在对象仍存在但不再匹配选择器时收到合成 DELETED，重新匹配时收到 ADDED。
func TestWatchSelectorTransitionSynthesizesDeleted(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()

	create := func(name string, labels map[string]any) map[string]any {
		t.Helper()
		resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", jsonBody(t, map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": name, "labels": labels},
		}))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create %s = %d %s", name, resp.StatusCode, body)
		}
		return decodeMap(t, body)
	}
	cm := create("transition", map[string]any{"app": "demo", "keep": "1"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchURL := srv.URL + "/api/v1/namespaces/default/configmaps?watch=true&labelSelector=" + url.QueryEscape("app=demo")
	watchReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, watchURL, nil)
	resp, err := client.Do(watchReq)
	if err != nil {
		t.Fatalf("open watch: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := s.WaitWatchers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(resp.Body)
	next := func() WatchEvent {
		t.Helper()
		type result struct {
			ev  WatchEvent
			err error
		}
		ch := make(chan result, 1)
		go func() {
			var ev WatchEvent
			err := dec.Decode(&ev)
			ch <- result{ev, err}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("decode event: %v", r.err)
			}
			return r.ev
		case <-time.After(3 * time.Second):
			t.Fatal("timed out reading watch event")
			return WatchEvent{}
		}
	}

	// 仍匹配的更新 -> MODIFIED。
	cm["data"] = map[string]any{"v": "1"}
	respPut, _ := req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/configmaps/transition", jsonBody(t, cm))
	if respPut.StatusCode != 200 {
		t.Fatalf("update matching = %d", respPut.StatusCode)
	}
	if ev := next(); ev.Type != "MODIFIED" || metaString(ev.Object, "name") != "transition" {
		t.Fatalf("matching update event = %s %s", ev.Type, metaString(ev.Object, "name"))
	}

	// 改为不匹配：对象仍存在，但应合成 DELETED（携带旧对象）。
	obj := decodeMap(t, func() []byte {
		_, b := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/transition", nil)
		return b
	}())
	obj["metadata"].(map[string]any)["labels"] = map[string]any{"app": "other", "keep": "1"}
	respPut, bodyPut := req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/configmaps/transition", jsonBody(t, obj))
	if respPut.StatusCode != 200 {
		t.Fatalf("update non-matching = %d %s", respPut.StatusCode, bodyPut)
	}
	ev := next()
	if ev.Type != "DELETED" || metaString(ev.Object, "name") != "transition" {
		t.Fatalf("selector-out event = %s %s", ev.Type, metaString(ev.Object, "name"))
	}
	if labels, _ := ev.Object["metadata"].(map[string]any)["labels"].(map[string]any); labels["app"] != "demo" {
		t.Fatalf("synthesized DELETED should carry previous matching object, got labels=%v", labels)
	}

	// 再次匹配：合成 ADDED。
	obj = decodeMap(t, func() []byte {
		_, b := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/transition", nil)
		return b
	}())
	obj["metadata"].(map[string]any)["labels"] = map[string]any{"app": "demo", "keep": "2"}
	respPut, bodyPut = req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/configmaps/transition", jsonBody(t, obj))
	if respPut.StatusCode != 200 {
		t.Fatalf("update re-matching = %d %s", respPut.StatusCode, bodyPut)
	}
	if ev := next(); ev.Type != "ADDED" || metaString(ev.Object, "name") != "transition" {
		t.Fatalf("selector-in event = %s %s", ev.Type, metaString(ev.Object, "name"))
	}

	// 匹配状态下删除 -> DELETED。
	respDel, _ := req(t, client, http.MethodDelete, srv.URL+"/api/v1/namespaces/default/configmaps/transition", nil)
	if respDel.StatusCode != 200 {
		t.Fatalf("delete = %d", respDel.StatusCode)
	}
	if ev := next(); ev.Type != "DELETED" || metaString(ev.Object, "name") != "transition" {
		t.Fatalf("delete event = %s %s", ev.Type, metaString(ev.Object, "name"))
	}
}

func TestWatchSelectorReplaySynthesizesTransitions(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()

	create := func(name string, labels map[string]any) map[string]any {
		t.Helper()
		resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", jsonBody(t, map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": name, "labels": labels},
		}))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create %s = %d %s", name, resp.StatusCode, body)
		}
		return decodeMap(t, body)
	}
	get := func(name string) map[string]any {
		t.Helper()
		resp, body := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps/"+name, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("get %s = %d %s", name, resp.StatusCode, body)
		}
		return decodeMap(t, body)
	}
	put := func(name string, obj map[string]any) {
		t.Helper()
		resp, body := req(t, client, http.MethodPut, srv.URL+"/api/v1/namespaces/default/configmaps/"+name, jsonBody(t, obj))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("put %s = %d %s", name, resp.StatusCode, body)
		}
	}
	setLabels := func(name string, labels map[string]any) {
		t.Helper()
		obj := get(name)
		obj["metadata"].(map[string]any)["labels"] = labels
		put(name, obj)
	}
	listRV := func() string {
		t.Helper()
		_, body := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps", nil)
		return decodeMap(t, body)["metadata"].(map[string]any)["resourceVersion"].(string)
	}
	type watchStream struct {
		resp   *http.Response
		dec    *json.Decoder
		cancel context.CancelFunc
	}
	openWatch := func(rv string) *watchStream {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		u := srv.URL + "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=" + url.QueryEscape(rv) + "&labelSelector=" + url.QueryEscape("app=demo")
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := client.Do(r)
		if err != nil {
			cancel()
			t.Fatalf("open watch: %v", err)
		}
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			cancel()
			t.Fatalf("watch status = %d body=%s", resp.StatusCode, b)
		}
		return &watchStream{resp: resp, dec: json.NewDecoder(resp.Body), cancel: cancel}
	}
	next := func(ws *watchStream) WatchEvent {
		t.Helper()
		type result struct {
			ev  WatchEvent
			err error
		}
		ch := make(chan result, 1)
		go func() {
			var ev WatchEvent
			err := ws.dec.Decode(&ev)
			ch <- result{ev, err}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("decode watch event: %v", r.err)
			}
			return r.ev
		case <-time.After(3 * time.Second):
			t.Fatal("timed out reading watch event")
			return WatchEvent{}
		}
	}

	// 场景 1（审阅复现）：baseRV 前创建后更新为不匹配；从 baseRV 带 selector 重连
	// 应按历史重放 [ADDED, DELETED]，而不是只过滤当前对象。
	baseRV := listRV()
	create("r1", map[string]any{"app": "demo"})
	setLabels("r1", map[string]any{"app": "other"})
	ws1 := openWatch(baseRV)
	if err := s.WaitWatchers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	ev := next(ws1)
	if ev.Type != "ADDED" || metaString(ev.Object, "name") != "r1" {
		t.Fatalf("replay event 1 = %s %s, want ADDED r1", ev.Type, metaString(ev.Object, "name"))
	}
	ev = next(ws1)
	if ev.Type != "DELETED" || metaString(ev.Object, "name") != "r1" {
		t.Fatalf("replay event 2 = %s %s, want DELETED r1", ev.Type, metaString(ev.Object, "name"))
	}
	ws1.cancel()
	_ = ws1.resp.Body.Close()
	deadline := time.Now().Add(time.Second)
	for s.WatcherCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	// 场景 2：baseRV2 时刻已有匹配 pre/gone、不匹配 off；之后：
	// pre 仍匹配更新 -> MODIFIED；gone 变为不匹配 -> 合成 DELETED；
	// off 变为匹配 -> 合成 ADDED；newmatch 创建 -> ADDED。
	create("pre", map[string]any{"app": "demo"})
	create("gone", map[string]any{"app": "demo"})
	create("off", map[string]any{"app": "other"})
	baseRV2 := listRV()
	preObj := get("pre")
	preObj["data"] = map[string]any{"v": "2"}
	put("pre", preObj)
	setLabels("gone", map[string]any{"app": "other"})
	setLabels("off", map[string]any{"app": "demo"})
	create("newmatch", map[string]any{"app": "demo"})

	ws2 := openWatch(baseRV2)
	want := []struct {
		typ  string
		name string
	}{
		{"MODIFIED", "pre"},
		{"DELETED", "gone"},
		{"ADDED", "off"},
		{"ADDED", "newmatch"},
	}
	for i, w := range want {
		ev := next(ws2)
		if ev.Type != w.typ || metaString(ev.Object, "name") != w.name {
			t.Fatalf("replay2 event %d = %s %s, want %s %s", i, ev.Type, metaString(ev.Object, "name"), w.typ, w.name)
		}
	}
	// 回放后 live 流沿用正确的 matched 状态：pre 改为不匹配应合成 DELETED。
	setLabels("pre", map[string]any{"app": "other"})
	ev = next(ws2)
	if ev.Type != "DELETED" || metaString(ev.Object, "name") != "pre" {
		t.Fatalf("live after selector replay = %s %s, want DELETED pre", ev.Type, metaString(ev.Object, "name"))
	}
	ws2.cancel()
	_ = ws2.resp.Body.Close()
	deadline = time.Now().Add(time.Second)
	for s.WatcherCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	// 场景 3：Seed 不产生历史事件。startRV 之后 Seed 的对象即使随后经 API 更新且仍匹配，
	// 也不能被反推成 startRV 已匹配（否则回放错发 MODIFIED）；按对象 RV 过滤后应合成 ADDED。
	baseRV3 := listRV()
	if err := s.Seed(map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": "seeded-after", "labels": map[string]any{"app": "demo"}},
	}); err != nil {
		t.Fatalf("seed after startRV: %v", err)
	}
	seeded := get("seeded-after")
	seeded["data"] = map[string]any{"v": "updated"}
	put("seeded-after", seeded)
	ws3 := openWatch(baseRV3)
	if err := s.WaitWatchers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	ev = next(ws3)
	if ev.Type != "ADDED" || metaString(ev.Object, "name") != "seeded-after" {
		t.Fatalf("post-startRV seed replay = %s %s, want ADDED seeded-after", ev.Type, metaString(ev.Object, "name"))
	}
	ws3.cancel()
	_ = ws3.resp.Body.Close()
	deadline = time.Now().Add(time.Second)
	for s.WatcherCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	// 场景 4：Seed 发生在 startRV 之前（对象 RV <= startRV），随后 API 更新仍匹配：
	// 该对象在 startRV 已存在且匹配，回放应发 MODIFIED。
	if err := s.Seed(map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": "seeded-before", "labels": map[string]any{"app": "demo"}},
	}); err != nil {
		t.Fatalf("seed before startRV: %v", err)
	}
	baseRV4 := listRV()
	seeded = get("seeded-before")
	seeded["data"] = map[string]any{"v": "updated"}
	put("seeded-before", seeded)
	ws4 := openWatch(baseRV4)
	if err := s.WaitWatchers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	ev = next(ws4)
	if ev.Type != "MODIFIED" || metaString(ev.Object, "name") != "seeded-before" {
		t.Fatalf("pre-startRV seed replay = %s %s, want MODIFIED seeded-before", ev.Type, metaString(ev.Object, "name"))
	}
	ws4.cancel()
	_ = ws4.resp.Body.Close()
}

// TestJSONPatchArrayAndRFC6902Semantics 覆盖 RFC 6902 数组 add 插入/追加、越界、replace/remove
// 与父路径缺失拒绝。
func TestJSONPatchArrayAndRFC6902Semantics(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()
	container := func(name string) map[string]any {
		return map[string]any{"name": name, "image": "busybox"}
	}
	deploy := map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "patcharr"},
		"spec": map[string]any{
			"replicas": 1,
			"template": map[string]any{
				"spec": map[string]any{"containers": []any{container("a"), container("b")}},
			},
		},
	}
	resp, body := req(t, client, http.MethodPost, srv.URL+"/apis/apps/v1/namespaces/default/deployments", jsonBody(t, deploy))
	if resp.StatusCode != 201 {
		t.Fatalf("create deployment = %d %s", resp.StatusCode, body)
	}
	names := func(respBody []byte) []string {
		doc := decodeMap(t, respBody)
		containers := doc["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
		out := make([]string, len(containers))
		for i, item := range containers {
			out[i] = item.(map[string]any)["name"].(string)
		}
		return out
	}
	eq := func(got []string, want ...string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range want {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}
	patch := func(contentType, raw string) (*http.Response, []byte) {
		t.Helper()
		return req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/patcharr", []byte(raw), map[string]string{"Content-Type": contentType})
	}

	// add 指定索引：插入并后移。
	resp, body = patch("application/json-patch+json", `[{"op":"add","path":"/spec/template/spec/containers/1","value":{"name":"mid","image":"busybox"}}]`)
	if resp.StatusCode != 200 || !eq(names(body), "a", "mid", "b") {
		t.Fatalf("add at index: %d %v %s", resp.StatusCode, names(body), body)
	}
	// add 索引 == len：追加。
	resp, body = patch("application/json-patch+json", `[{"op":"add","path":"/spec/template/spec/containers/3","value":{"name":"end","image":"busybox"}}]`)
	if resp.StatusCode != 200 || !eq(names(body), "a", "mid", "b", "end") {
		t.Fatalf("add at len: %d %v", resp.StatusCode, names(body))
	}
	// add "-"：追加。
	resp, body = patch("application/json-patch+json", `[{"op":"add","path":"/spec/template/spec/containers/-","value":{"name":"dash","image":"busybox"}}]`)
	if resp.StatusCode != 200 || !eq(names(body), "a", "mid", "b", "end", "dash") {
		t.Fatalf("add dash: %d %v", resp.StatusCode, names(body))
	}
	// add 越界（len+1）-> 422。
	resp, body = patch("application/json-patch+json", `[{"op":"add","path":"/spec/template/spec/containers/6","value":{"name":"bad"}}]`)
	if resp.StatusCode != 422 {
		t.Fatalf("add out of range: %d %s", resp.StatusCode, body)
	}
	// replace 指定索引：替换不改变长度。
	resp, body = patch("application/json-patch+json", `[{"op":"replace","path":"/spec/template/spec/containers/1","value":{"name":"MID","image":"busybox"}}]`)
	if resp.StatusCode != 200 || !eq(names(body), "a", "MID", "b", "end", "dash") {
		t.Fatalf("replace index: %d %v", resp.StatusCode, names(body))
	}
	// replace 越界、"-"、缺失父路径/键 -> 422。
	for _, raw := range []string{
		`[{"op":"replace","path":"/spec/template/spec/containers/9","value":{"name":"x"}}]`,
		`[{"op":"replace","path":"/spec/template/spec/containers/-","value":{"name":"x"}}]`,
		`[{"op":"replace","path":"/spec/nonexistent","value":1}]`,
		`[{"op":"add","path":"/spec/missing/child","value":1}]`,
	} {
		resp, body = patch("application/json-patch+json", raw)
		if resp.StatusCode != 422 {
			t.Fatalf("invalid patch %s = %d %s", raw, resp.StatusCode, body)
		}
	}
	// remove 指定索引：删除并前移。
	resp, body = patch("application/json-patch+json", `[{"op":"remove","path":"/spec/template/spec/containers/2"}]`)
	if resp.StatusCode != 200 || !eq(names(body), "a", "MID", "end", "dash") {
		t.Fatalf("remove index: %d %v", resp.StatusCode, names(body))
	}
	for _, raw := range []string{
		`[{"op":"remove","path":"/spec/template/spec/containers/9"}]`,
		`[{"op":"remove","path":"/spec/template/spec/containers/-"}]`,
	} {
		resp, body = patch("application/json-patch+json", raw)
		if resp.StatusCode != 422 {
			t.Fatalf("invalid remove %s = %d %s", raw, resp.StatusCode, body)
		}
	}
	// test 操作成功/失败。
	resp, _ = patch("application/json-patch+json", `[{"op":"test","path":"/spec/template/spec/containers/0/name","value":"a"}]`)
	if resp.StatusCode != 200 {
		t.Fatalf("test op success status = %d", resp.StatusCode)
	}
	resp, _ = patch("application/json-patch+json", `[{"op":"test","path":"/spec/template/spec/containers/0/name","value":"wrong"}]`)
	if resp.StatusCode != 422 {
		t.Fatalf("test op failure status = %d", resp.StatusCode)
	}

	// handlePutScale 使用同一 JSON Patch 实现：对象 add 生效。
	resp, body = req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/patcharr/scale",
		[]byte(`[{"op":"add","path":"/spec/replicas","value":7}]`), map[string]string{"Content-Type": "application/json-patch+json"})
	if resp.StatusCode != 200 {
		t.Fatalf("scale json patch = %d %s", resp.StatusCode, body)
	}
	if scale := decodeMap(t, body); scale["spec"].(map[string]any)["replicas"].(float64) != 7 {
		t.Fatalf("scale json patch replicas = %v", scale["spec"])
	}
	// 数组路径缺失父级同样拒绝。
	resp, body = req(t, client, http.MethodPatch, srv.URL+"/apis/apps/v1/namespaces/default/deployments/patcharr/scale",
		[]byte(`[{"op":"add","path":"/spec/missing/arr/0","value":1}]`), map[string]string{"Content-Type": "application/json-patch+json"})
	if resp.StatusCode != 422 {
		t.Fatalf("scale json patch missing parent = %d %s", resp.StatusCode, body)
	}
}

// TestScaleDryRunAndResourceVersionConflict 覆盖 scale 子资源的 dryRun=All 与
// 乐观并发 resourceVersion 409。
func TestScaleDryRunAndResourceVersionConflict(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()
	deploy := map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "scaled"},
		"spec":     map[string]any{"replicas": 2},
	}
	resp, body := req(t, client, http.MethodPost, srv.URL+"/apis/apps/v1/namespaces/default/deployments", jsonBody(t, deploy))
	if resp.StatusCode != 201 {
		t.Fatalf("create deployment = %d %s", resp.StatusCode, body)
	}
	scaleURL := srv.URL + "/apis/apps/v1/namespaces/default/deployments/scaled/scale"
	deployURL := srv.URL + "/apis/apps/v1/namespaces/default/deployments/scaled"
	listRV := func() string {
		t.Helper()
		_, b := req(t, client, http.MethodGet, srv.URL+"/apis/apps/v1/namespaces/default/deployments", nil)
		return decodeMap(t, b)["metadata"].(map[string]any)["resourceVersion"].(string)
	}
	currentReplicas := func() (int64, string) {
		t.Helper()
		_, b := req(t, client, http.MethodGet, deployURL, nil)
		doc := decodeMap(t, b)
		return int64(doc["spec"].(map[string]any)["replicas"].(float64)), metaString(doc, "resourceVersion")
	}

	_, b := req(t, client, http.MethodGet, scaleURL, nil)
	scale := decodeMap(t, b)
	rv1 := metaString(scale, "resourceVersion")
	listBefore := listRV()
	scale["spec"].(map[string]any)["replicas"] = 3
	resp, body = req(t, client, http.MethodPut, scaleURL, jsonBody(t, scale))
	if resp.StatusCode != 200 {
		t.Fatalf("scale put = %d %s", resp.StatusCode, body)
	}
	updatedScale := decodeMap(t, body)
	rv2 := metaString(updatedScale, "resourceVersion")
	if rv2 == rv1 || updatedScale["spec"].(map[string]any)["replicas"].(float64) != 3 {
		t.Fatalf("scale after put = %v", updatedScale)
	}
	if listRV() == listBefore {
		t.Fatal("scale put did not advance resourceVersion")
	}
	if replicas, _ := currentReplicas(); replicas != 3 {
		t.Fatalf("deployment replicas after scale put = %d", replicas)
	}

	// 过期 resourceVersion 的 PUT -> 409，对象未变。
	stale := decodeMap(t, jsonBody(t, updatedScale))
	stale["metadata"].(map[string]any)["resourceVersion"] = rv1
	stale["spec"].(map[string]any)["replicas"] = 9
	rvBefore := listRV()
	resp, body = req(t, client, http.MethodPut, scaleURL, jsonBody(t, stale))
	if resp.StatusCode != 409 {
		t.Fatalf("stale scale put = %d %s", resp.StatusCode, body)
	}
	if reason, _, _ := statusOf(t, body); reason != "Conflict" {
		t.Fatalf("stale scale put reason = %q", reason)
	}
	if rvAfter := listRV(); rvAfter != rvBefore {
		t.Fatalf("stale scale put advanced RV: %s -> %s", rvBefore, rvAfter)
	}
	if replicas, _ := currentReplicas(); replicas != 3 {
		t.Fatalf("stale scale put mutated replicas: %d", replicas)
	}

	// PATCH 带过期 metadata.resourceVersion -> 409。
	resp, body = req(t, client, http.MethodPatch, scaleURL,
		jsonBody(t, map[string]any{"metadata": map[string]any{"resourceVersion": rv1}, "spec": map[string]any{"replicas": 8}}),
		map[string]string{"Content-Type": "application/merge-patch+json"})
	if resp.StatusCode != 409 {
		t.Fatalf("stale scale patch = %d %s", resp.StatusCode, body)
	}
	if replicas, _ := currentReplicas(); replicas != 3 {
		t.Fatalf("stale scale patch mutated replicas: %d", replicas)
	}

	// dryRun=All PUT/PATCH：返回预览，不写对象、不递增 RV、不发 watch。
	_, b = req(t, client, http.MethodGet, scaleURL, nil)
	scale = decodeMap(t, b)
	scale["spec"].(map[string]any)["replicas"] = 7
	rvDry := listRV()
	s.mu.Lock()
	historyBefore := len(s.history)
	s.mu.Unlock()
	resp, body = req(t, client, http.MethodPut, scaleURL+"?dryRun=All", jsonBody(t, scale))
	if resp.StatusCode != 200 || decodeMap(t, body)["spec"].(map[string]any)["replicas"].(float64) != 7 {
		t.Fatalf("dryRun scale put = %d %s", resp.StatusCode, body)
	}
	if listRV() != rvDry {
		t.Fatal("dryRun scale put advanced RV")
	}
	resp, body = req(t, client, http.MethodPatch, scaleURL+"?dryRun=All",
		[]byte(`{"spec":{"replicas":6}}`), map[string]string{"Content-Type": "application/merge-patch+json"})
	if resp.StatusCode != 200 || decodeMap(t, body)["spec"].(map[string]any)["replicas"].(float64) != 6 {
		t.Fatalf("dryRun scale patch = %d %s", resp.StatusCode, body)
	}
	s.mu.Lock()
	historyAfter := len(s.history)
	s.mu.Unlock()
	if historyAfter != historyBefore {
		t.Fatalf("dryRun scale emitted watch events: history %d -> %d", historyBefore, historyAfter)
	}
	if listRV() != rvDry || func() int64 { r, _ := currentReplicas(); return r }() != 3 {
		t.Fatal("dryRun scale patch persisted state")
	}

	// 非 dryRun PATCH（省略 RV 保持宽松）成功落库。
	resp, body = req(t, client, http.MethodPatch, scaleURL,
		[]byte(`{"spec":{"replicas":4}}`), map[string]string{"Content-Type": "application/merge-patch+json"})
	if resp.StatusCode != 200 || decodeMap(t, body)["spec"].(map[string]any)["replicas"].(float64) != 4 {
		t.Fatalf("scale patch = %d %s", resp.StatusCode, body)
	}
	if replicas, _ := currentReplicas(); replicas != 4 {
		t.Fatalf("scale patch replicas = %d", replicas)
	}
}

func TestPodLogsTailFollowPreviousAndValidation(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "logpod"},
		"spec": map[string]any{"containers": []any{
			map[string]any{"name": "app", "image": "nginx"},
			map[string]any{"name": "sidecar", "image": "busybox"},
		}},
	}
	resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/pods", jsonBody(t, pod))
	if resp.StatusCode != 201 {
		t.Fatalf("create pod = %d %s", resp.StatusCode, body)
	}
	s.SetPodLog("default", "logpod", "app", "line1", "line2", "line3")
	s.SetPodPreviousLog("default", "logpod", "app", "old-line")
	s.SetPodLog("default", "logpod", "sidecar", "side\n")

	// 缺 container 且多容器 -> 400。
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log", nil)
	if resp.StatusCode != 400 || !strings.Contains(string(body), "container name must be specified") {
		t.Fatalf("ambiguous container = %d %s", resp.StatusCode, body)
	}
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=nope", nil)
	if resp.StatusCode != 400 {
		t.Fatalf("invalid container = %d", resp.StatusCode)
	}
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=app", nil)
	if resp.StatusCode != 200 || string(body) != "line1\nline2\nline3\n" {
		t.Fatalf("logs = %d %q", resp.StatusCode, body)
	}
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=app&tailLines=1", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("tailLines status = %d", resp.StatusCode)
	}
	if string(body) != "line3\n" {
		t.Fatalf("tailLines = %q", body)
	}
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=app&timestamps=1", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("timestamps status = %d", resp.StatusCode)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		ts, _, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("timestamped line = %q", line)
		}
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			t.Fatalf("line timestamp %q: %v", ts, err)
		}
	}
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=app&previous=1", nil)
	if resp.StatusCode != 200 || string(body) != "old-line\n" {
		t.Fatalf("previous logs = %d %q", resp.StatusCode, body)
	}
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=sidecar&previous=1", nil)
	if resp.StatusCode != 400 {
		t.Fatalf("missing previous = %d", resp.StatusCode)
	}
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/missing/log", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("missing pod log = %d", resp.StatusCode)
	}
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=sidecar&limitBytes=3", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("limitBytes status = %d", resp.StatusCode)
	}
	if string(body) != "sid" {
		t.Fatalf("limitBytes = %q", body)
	}

	// follow：先 tailLines=0，追加后实时输出，ctx 取消结束。
	ctx, cancel := context.WithCancel(context.Background())
	reqFollow, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/logpod/log?container=app&follow=1&tailLines=0", nil)
	respFollow, err := client.Do(reqFollow)
	if err != nil {
		t.Fatalf("follow: %v", err)
	}
	br := bufio.NewReader(respFollow.Body)
	readLine := func() string {
		t.Helper()
		type result struct {
			line string
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			line, err := br.ReadString('\n')
			ch <- result{line, err}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("read follow line: %v", r.err)
			}
			return r.line
		case <-time.After(2 * time.Second):
			t.Fatal("timed out reading follow line")
			return ""
		}
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		s.AppendPodLog("default", "logpod", "app", "live1")
		s.AppendPodLog("default", "logpod", "app", "live2\n")
	}()
	if got := readLine(); got != "live1\n" {
		t.Fatalf("follow line1 = %q", got)
	}
	if got := readLine(); got != "live2\n" {
		t.Fatalf("follow line2 = %q", got)
	}
	cancel()
	_ = respFollow.Body.Close()

	// 单容器 pod：缺省 container 自动选择。
	single := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "single"},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "main"}}},
	}
	resp, _ = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/pods", jsonBody(t, single))
	if resp.StatusCode != 201 {
		t.Fatalf("single pod create = %d", resp.StatusCode)
	}
	s.SetPodLog("default", "single", "main", "hello")
	_, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/single/log", nil)
	if string(body) != "hello\n" {
		t.Fatalf("single pod log = %q", body)
	}
}

func TestPodLogFollowAfterCloseAndCloseWakesWaiters(t *testing.T) {
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "closepod"},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "busybox"}}},
	}
	s := New(WithObjects(pod))
	srv := s.ServeTCP(t)
	client := srv.Client()
	s.SetPodLog("default", "closepod", "app", "line1")

	followCtx, cancelFollow := context.WithCancel(context.Background())
	defer cancelFollow()
	followReq, _ := http.NewRequestWithContext(followCtx, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/closepod/log?container=app&follow=1&tailLines=0", nil)
	followResp, err := client.Do(followReq)
	if err != nil {
		t.Fatalf("open follow: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		n := len(s.logWaiters)
		s.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("follow handler did not register log waiter")
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Close 清除并关闭 waiter，已存在的 follow 被唤醒并结束。
	s.Close()
	s.mu.Lock()
	waitersAfterClose := len(s.logWaiters)
	s.mu.Unlock()
	if waitersAfterClose != 0 {
		t.Fatalf("logWaiters not cleared by Close: %d", waitersAfterClose)
	}
	followDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, followResp.Body)
		_ = followResp.Body.Close()
		close(followDone)
	}()
	select {
	case <-followDone:
	case <-time.After(2 * time.Second):
		t.Fatal("existing pod log follow was not woken by Close")
	}

	// Close 后新 follow 返回 503 且不重新登记 waiter。
	resp, _ := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/closepod/log?container=app&follow=1", nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("follow after Close status = %d", resp.StatusCode)
	}
	// Close 后写入日志（notifyLogLocked）也不得重新创建 waiter 映射。
	s.SetPodLog("default", "closepod", "app", "after-close")
	s.mu.Lock()
	waitersFinal := len(s.logWaiters)
	s.mu.Unlock()
	if waitersFinal != 0 {
		t.Fatalf("logWaiters repopulated after Close: %d", waitersFinal)
	}
}

// ---------------- WebSocket helpers for exec -------------------------------

func writeClientWSFrame(t *testing.T, conn net.Conn, fin bool, opcode byte, payload []byte) {
	t.Helper()
	var header []byte
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	header = append(header, b0)
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, 0x80|byte(n))
	case n <= 0xFFFF:
		header = append(header, 0x80|126, byte(n>>8), byte(n))
	default:
		header = append(header, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}
	header = append(header, mask[:]...)
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := conn.Write(append(header, masked...)); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}
}

func readServerWSFrame(t *testing.T, br *bufio.Reader) (byte, []byte, error) {
	t.Helper()
	first, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	second, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	opcode := first & 0x0F
	if second&0x80 != 0 {
		t.Fatal("server frame unexpectedly masked")
	}
	length := int64(second & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	return opcode, payload, nil
}

func openWSExec(t *testing.T, addr, namespace, pod string, query string, protocols string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial fake apiserver: %v", err)
	}
	wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	var b strings.Builder
	path := "/api/v1/namespaces/" + namespace + "/pods/" + pod + "/exec"
	if query != "" {
		path += "?" + query
	}
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: fake\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", path, wsKey)
	if protocols != "" {
		fmt.Fprintf(&b, "Sec-WebSocket-Protocol: %s\r\n", protocols)
	}
	b.WriteString("\r\n")
	if _, err := conn.Write([]byte(b.String())); err != nil {
		_ = conn.Close()
		t.Fatalf("write ws request: %v", err)
	}
	br := bufio.NewReader(conn)
	var head strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			t.Fatalf("read ws response head: %v (so far %q)", err, head.String())
		}
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	return conn, br, head.String()
}

func TestPodExecWebSocketEchoPingCloseAndErrors(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := srv.Client()
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "execpod"},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "busybox"}}},
	}
	resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/pods", jsonBody(t, pod))
	if resp.StatusCode != 201 {
		t.Fatalf("create pod = %d %s", resp.StatusCode, body)
	}
	u, _ := url.Parse(srv.URL)
	addr := u.Host

	// 非升级请求 -> 400。
	resp, body = req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/pods/execpod/exec?command=sh", nil)
	if resp.StatusCode != 400 || !strings.Contains(string(body), "Upgrade request required") {
		t.Fatalf("non-upgrade exec = %d %s", resp.StatusCode, body)
	}
	// 不支持的子协议 -> 400。
	conn0, _, head0 := openWSExec(t, addr, "default", "execpod", "command=sh", "unknown.protocol")
	if !strings.Contains(head0, " 400 ") {
		t.Fatalf("unsupported protocol handshake = %q", head0)
	}
	_ = conn0.Close()
	// 不存在的 pod -> 404。
	conn1, _, head1 := openWSExec(t, addr, "default", "missing", "command=sh", "v5.channel.k8s.io")
	if !strings.Contains(head1, " 404 ") {
		t.Fatalf("missing pod exec handshake = %q", head1)
	}
	_ = conn1.Close()

	// 正常握手（v5 子协议）。
	wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	conn, br, head := openWSExec(t, addr, "default", "execpod", "command=sh&stdin=true&stdout=true&stderr=true&tty=true&container=app", "v4.channel.k8s.io, v5.channel.k8s.io")
	if !strings.Contains(head, " 101 Switching Protocols") {
		t.Fatalf("exec handshake head = %q", head)
	}
	if !strings.Contains(head, "Sec-WebSocket-Accept: "+wantAccept) {
		t.Fatalf("accept mismatch: %q", head)
	}
	if !strings.Contains(head, "Sec-WebSocket-Protocol: v4.channel.k8s.io") {
		t.Fatalf("protocol negotiation = %q", head)
	}
	// 回显：channel 0 stdin -> channel 1 stdout。
	writeClientWSFrame(t, conn, true, 0x2, append([]byte{0}, []byte("hello world")...))
	op, payload, err := readServerWSFrame(t, br)
	if err != nil || op != 0x2 || len(payload) != 1+len("hello world") || payload[0] != 1 || string(payload[1:]) != "hello world" {
		t.Fatalf("echo frame = op=%d payload=%v err=%v", op, payload, err)
	}
	// 分片 binary 消息重组。
	writeClientWSFrame(t, conn, false, 0x2, append([]byte{0}, []byte("frag")...))
	writeClientWSFrame(t, conn, true, 0x0, []byte("mented"))
	op, payload, err = readServerWSFrame(t, br)
	if err != nil || op != 0x2 || payload[0] != 1 || string(payload[1:]) != "fragmented" {
		t.Fatalf("fragmented echo = op=%d payload=%v err=%v", op, payload, err)
	}
	// resize 通道被忽略（不产生输出）。
	writeClientWSFrame(t, conn, true, 0x2, append([]byte{4}, []byte("80x24")...))
	// ping -> pong。
	writeClientWSFrame(t, conn, true, 0x9, []byte("ping"))
	op, payload, err = readServerWSFrame(t, br)
	if err != nil || op != 0xA || string(payload) != "ping" {
		t.Fatalf("ping frame = op=%d payload=%v err=%v", op, payload, err)
	}
	// close -> server close 帧并关闭连接。
	writeClientWSFrame(t, conn, true, 0x8, []byte{0x03, 0xE8})
	op, _, err = readServerWSFrame(t, br)
	if err != nil || op != 0x8 {
		t.Fatalf("close frame = op=%d err=%v", op, err)
	}
	_ = conn.Close()

	// greeting + echo=false 不产生回显。
	greet := New(WithExecGreeting("welcome"), WithExecEcho(false))
	greetSrv := greet.ServeTCP(t)
	resp, _ = req(t, greetSrv.Client(), http.MethodPost, greetSrv.URL+"/api/v1/namespaces/default/pods", jsonBody(t, pod))
	if resp.StatusCode != 201 {
		t.Fatalf("greet pod create = %d", resp.StatusCode)
	}
	gu, _ := url.Parse(greetSrv.URL)
	gconn, gbr, ghead := openWSExec(t, gu.Host, "default", "execpod", "command=sh&container=app", "v5.channel.k8s.io")
	if !strings.Contains(ghead, " 101 ") || !strings.Contains(ghead, "Sec-WebSocket-Protocol: v5.channel.k8s.io") {
		t.Fatalf("greet handshake = %q", ghead)
	}
	op, payload, err = readServerWSFrame(t, gbr)
	if err != nil || op != 0x2 || payload[0] != 1 || string(payload[1:]) != "welcome" {
		t.Fatalf("greeting frame = op=%d payload=%v err=%v", op, payload, err)
	}
	writeClientWSFrame(t, gconn, true, 0x2, append([]byte{0}, []byte("ignored")...))
	writeClientWSFrame(t, gconn, true, 0x9, []byte("p"))
	op, payload, err = readServerWSFrame(t, gbr)
	if err != nil || op != 0xA || string(payload) != "p" {
		t.Fatalf("after ignored stdin expected pong, got op=%d payload=%v err=%v", op, payload, err)
	}
	greet.Close()
	_ = gconn.Close()
}

func TestPodExecWebSocketFragmentsControlAndLimits(t *testing.T) {
	s := New(WithExecMaxMessageBytes(16))
	srv := s.ServeTCP(t)
	client := srv.Client()
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "execpod"},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "busybox"}}},
	}
	resp, body := req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/pods", jsonBody(t, pod))
	if resp.StatusCode != 201 {
		t.Fatalf("create pod = %d %s", resp.StatusCode, body)
	}
	u, _ := url.Parse(srv.URL)
	addr := u.Host
	query := "command=sh&stdin=true&stdout=true&container=app"

	// ping 穿插在分片之间：pong 之后 continuation 仍正确拼接并回显。
	conn, br, head := openWSExec(t, addr, "default", "execpod", query, "v5.channel.k8s.io")
	if !strings.Contains(head, " 101 ") {
		t.Fatalf("handshake = %q", head)
	}
	writeClientWSFrame(t, conn, false, 0x2, append([]byte{0}, []byte("hel")...))
	writeClientWSFrame(t, conn, true, 0x9, []byte("mid-ping"))
	op, payload, err := readServerWSFrame(t, br)
	if err != nil || op != 0xA || string(payload) != "mid-ping" {
		t.Fatalf("interleaved ping reply = op=%d payload=%q err=%v", op, payload, err)
	}
	writeClientWSFrame(t, conn, true, 0x0, []byte("lo!"))
	op, payload, err = readServerWSFrame(t, br)
	if err != nil || op != 0x2 || len(payload) != 7 || payload[0] != 1 || string(payload[1:]) != "hello!" {
		t.Fatalf("interleaved fragment echo = op=%d payload=%q err=%v", op, payload, err)
	}
	_ = conn.Close()

	// 分片中途 close：服务器响应 close 并结束连接。
	conn2, br2, head2 := openWSExec(t, addr, "default", "execpod", query, "v5.channel.k8s.io")
	if !strings.Contains(head2, " 101 ") {
		t.Fatalf("handshake2 = %q", head2)
	}
	writeClientWSFrame(t, conn2, false, 0x2, append([]byte{0}, []byte("half")...))
	writeClientWSFrame(t, conn2, true, 0x8, []byte{0x03, 0xE8})
	op, payload, err = readServerWSFrame(t, br2)
	if err != nil || op != 0x8 {
		t.Fatalf("close mid-fragment reply = op=%d payload=%v err=%v", op, payload, err)
	}
	if len(payload) >= 2 && binary.BigEndian.Uint16(payload[:2]) != 1000 {
		t.Fatalf("close mid-fragment code = %d", binary.BigEndian.Uint16(payload[:2]))
	}
	_ = conn2.Close()

	// 意外 continuation（无起始分片）-> 协议错误 1002。
	conn3, br3, _ := openWSExec(t, addr, "default", "execpod", query, "v5.channel.k8s.io")
	writeClientWSFrame(t, conn3, true, 0x0, []byte("orphan"))
	op, payload, err = readServerWSFrame(t, br3)
	if err != nil || op != 0x8 || len(payload) < 2 || binary.BigEndian.Uint16(payload[:2]) != 1002 {
		t.Fatalf("orphan continuation reply = op=%d payload=%v err=%v", op, payload, err)
	}
	_ = conn3.Close()

	// 跨分片累计超过上限（16 字节）-> 1009；单帧超限同样 1009。
	conn4, br4, _ := openWSExec(t, addr, "default", "execpod", query, "v5.channel.k8s.io")
	writeClientWSFrame(t, conn4, false, 0x2, append([]byte{0}, []byte("123456789")...)) // 10 字节
	writeClientWSFrame(t, conn4, true, 0x0, []byte("abcdefghij"))                       // 再 10 字节，总计 20
	op, payload, err = readServerWSFrame(t, br4)
	if err != nil || op != 0x8 || len(payload) < 2 || binary.BigEndian.Uint16(payload[:2]) != 1009 {
		t.Fatalf("fragment overflow reply = op=%d payload=%v err=%v", op, payload, err)
	}
	_ = conn4.Close()

	conn5, br5, _ := openWSExec(t, addr, "default", "execpod", query, "v5.channel.k8s.io")
	writeClientWSFrame(t, conn5, true, 0x2, append([]byte{0}, []byte(strings.Repeat("x", 20))...))
	op, payload, err = readServerWSFrame(t, br5)
	if err != nil || op != 0x8 || len(payload) < 2 || binary.BigEndian.Uint16(payload[:2]) != 1009 {
		t.Fatalf("single frame overflow reply = op=%d payload=%v err=%v", op, payload, err)
	}
	_ = conn5.Close()

	// 控制帧上限独立于数据消息 max：20 字节 ping（> maxMessage 16）仍应得到 pong；
	// 126 字节控制帧违反 RFC 6455 ≤125 约束 -> 1002。
	conn6, br6, _ := openWSExec(t, addr, "default", "execpod", query, "v5.channel.k8s.io")
	pingPayload := []byte(strings.Repeat("p", 20))
	writeClientWSFrame(t, conn6, true, 0x9, pingPayload)
	op, payload, err = readServerWSFrame(t, br6)
	if err != nil || op != 0xA || string(payload) != string(pingPayload) {
		t.Fatalf("oversized-data-limit ping reply = op=%d payload=%q err=%v", op, payload, err)
	}
	writeClientWSFrame(t, conn6, true, 0x9, []byte(strings.Repeat("q", 126)))
	op, payload, err = readServerWSFrame(t, br6)
	if err != nil || op != 0x8 || len(payload) < 2 || binary.BigEndian.Uint16(payload[:2]) != 1002 {
		t.Fatalf("control frame >125 reply = op=%d payload=%v err=%v", op, payload, err)
	}
	_ = conn6.Close()

	// 未知控制 opcode 0xB-0xF（RFC 6455 保留控制帧）-> 协议错误 close 1002。
	for _, controlOp := range []byte{0xB, 0xC, 0xD, 0xE, 0xF} {
		connX, brX, _ := openWSExec(t, addr, "default", "execpod", query, "v5.channel.k8s.io")
		writeClientWSFrame(t, connX, true, controlOp, []byte("?"))
		rop, rpayload, rerr := readServerWSFrame(t, brX)
		if rerr != nil || rop != 0x8 || len(rpayload) < 2 || binary.BigEndian.Uint16(rpayload[:2]) != 1002 {
			t.Fatalf("unknown control opcode 0x%X reply = op=0x%X payload=%v err=%v", controlOp, rop, rpayload, rerr)
		}
		_ = connX.Close()
	}
}

func TestKubeconfigHelpersAndTLS(t *testing.T) {
	s := New(WithToken("kc-token"))
	srv := s.ServeTCP(t)
	kc := Kubeconfig(srv.URL, KubeconfigOptions{Token: "kc-token", Namespace: "team-a"})
	text := string(kc)
	for _, want := range []string{
		"apiVersion: v1",
		"kind: Config",
		`server: "` + srv.URL + `"`,
		`token: "kc-token"`,
		`namespace: "team-a"`,
		`current-context: "fake-context"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("kubeconfig missing %q:\n%s", want, text)
		}
	}
	path := WriteKubeconfig(t, t.TempDir()+"/kubeconfig", srv.URL, KubeconfigOptions{})
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("kubeconfig file = %v %v", info, err)
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), `"fake-k8s-token"`) {
		t.Fatalf("default token missing: %s", data)
	}
	// insecure 选项与 CA 选项互斥优先级（CA 优先）。
	insecure := string(Kubeconfig("https://example.invalid", KubeconfigOptions{InsecureSkipTLSVerify: true}))
	if !strings.Contains(insecure, "insecure-skip-tls-verify: true") {
		t.Fatalf("insecure kubeconfig = %s", insecure)
	}
	// TLS server + 自签 CA。
	s2 := New(WithToken("tls-token"))
	tlsSrv := s2.ServeTLS(t)
	ca := CACertPEM(tlsSrv)
	if len(ca) == 0 {
		t.Fatal("CACertPEM empty")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("CA PEM not parseable")
	}
	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	resp, body := req(t, tlsClient, http.MethodGet, tlsSrv.URL+"/version", nil, map[string]string{"Authorization": "Bearer tls-token"})
	if resp.StatusCode != 200 {
		t.Fatalf("TLS version request = %d %s", resp.StatusCode, body)
	}
	tlsKC := string(Kubeconfig(tlsSrv.URL, KubeconfigOptions{Token: "tls-token", CA: ca}))
	if !strings.Contains(tlsKC, "certificate-authority-data: ") {
		t.Fatalf("TLS kubeconfig missing CA data: %s", tlsKC)
	}
	// CA 优先于 insecure。
	preferCA := string(Kubeconfig(tlsSrv.URL, KubeconfigOptions{CA: ca, InsecureSkipTLSVerify: true}))
	if strings.Contains(preferCA, "insecure-skip-tls-verify") || !strings.Contains(preferCA, "certificate-authority-data: ") {
		t.Fatalf("CA must take precedence over insecure: %s", preferCA)
	}
}

func TestRequestBodyLimitAndFaultMatchReentrant(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := &http.Client{Timeout: 10 * time.Second}

	// Fault.Match 在锁外执行：回调内可安全调用 Server 方法（Requests/WatcherCount）。
	s.Inject(Fault{
		Match: func(r *http.Request) bool {
			_ = s.Requests()
			_ = s.WatcherCount()
			return r.URL.Path == "/version"
		},
		Status: http.StatusTeapot,
		Body:   `{"message":"teapot"}`,
	})
	resp, body := req(t, client, http.MethodGet, srv.URL+"/version", nil)
	if resp.StatusCode != http.StatusTeapot || !strings.Contains(string(body), "teapot") {
		t.Fatalf("reentrant match fault = %d %s", resp.StatusCode, body)
	}
	s.ClearFaults()

	// 超过 maxRequestBodyBytes 的请求返回 413 标准 Status，审计体被截断且不无界保存。
	oversized := bytes.Repeat([]byte("x"), maxRequestBodyBytes+1)
	resp, body = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/configmaps", oversized, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d body=%s", resp.StatusCode, body)
	}
	if reason, _, code := statusOf(t, body); reason != "RequestEntityTooLarge" || code != 413 {
		t.Fatalf("oversized status = %q %v", reason, code)
	}
	reqs := s.Requests()
	last := reqs[len(reqs)-1]
	if !last.BodyTruncated || len(last.Body) > maxAuditBody {
		t.Fatalf("oversized audit record = truncated=%v len=%d", last.BodyTruncated, len(last.Body))
	}
	// 之后正常小请求仍可用。
	resp, _ = req(t, client, http.MethodGet, srv.URL+"/version", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("version after oversized = %d", resp.StatusCode)
	}
}

func TestConcurrencyAuditAndCloseStopsStreams(t *testing.T) {
	s := New()
	srv := s.ServeTCP(t)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*8)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("cm-%d", i)
			obj := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": name}, "data": map[string]any{"i": fmt.Sprint(i)}}
			resp, err := client.Post(srv.URL+"/api/v1/namespaces/default/configmaps", "application/json", bytes.NewReader(jsonBody(t, obj)))
			if err != nil {
				errCh <- err
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 201 {
				errCh <- fmt.Errorf("create %s: %d %s", name, resp.StatusCode, body)
				return
			}
			resp, err = client.Get(srv.URL + "/api/v1/namespaces/default/configmaps/" + name)
			if err != nil {
				errCh <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			resp, err = client.Get(srv.URL + "/api/v1/namespaces/default/configmaps?labelSelector=" + url.QueryEscape("app=none"))
			if err != nil {
				errCh <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("worker: %v", err)
	}
	reqs := s.Requests()
	if len(reqs) < workers*3 {
		t.Fatalf("audit records = %d, want >= %d", len(reqs), workers*3)
	}
	reqs[0].Method = "MUTATED"
	if s.Requests()[0].Method == "MUTATED" {
		t.Fatal("Requests returned internal slice")
	}

	// 活跃 watch 与 hijack 连接在 Close 后退出。
	ctx := context.Background()
	watchReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps?watch=true", nil)
	watchResp, err := client.Do(watchReq)
	if err != nil {
		t.Fatalf("open watch: %v", err)
	}
	if err := s.WaitWatchers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "wp"}, "spec": map[string]any{"containers": []any{map[string]any{"name": "app"}}}}
	_, _ = req(t, client, http.MethodPost, srv.URL+"/api/v1/namespaces/default/pods", jsonBody(t, pod))
	wsConn, _, head := openWSExec(t, u.Host, "default", "wp", "command=sh&container=app", "v5.channel.k8s.io")
	if !strings.Contains(head, " 101 ") {
		t.Fatalf("ws handshake = %q", head)
	}
	s.Close()
	watchDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, watchResp.Body)
		_ = watchResp.Body.Close()
		close(watchDone)
	}()
	select {
	case <-watchDone:
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not end after Close")
	}
	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := wsConn.Read(buf); err == nil {
		t.Fatal("hijacked exec connection remained open after Close")
	}
	_ = wsConn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		watchers := len(s.watchers)
		hijacked := len(s.hijacked)
		s.mu.Unlock()
		if watchers == 0 && hijacked == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("leaked state after Close: watchers=%d hijacked=%d", watchers, hijacked)
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Close 后新 watch 请求返回 503 而非挂起。
	resp, _ := req(t, client, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps?watch=true", nil)
	if resp.StatusCode != 503 {
		t.Fatalf("watch after close = %d", resp.StatusCode)
	}
}

func TestNoGoroutineLeakAfterClose(t *testing.T) {
	runtime.GC()
	baseline := runtime.NumGoroutine()
	s := New()
	srv := httptest.NewServer(s.Handler())
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	versionURL := srv.URL + "/version"
	resp, err := client.Get(versionURL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	ctx, cancel := context.WithCancel(context.Background())
	watchReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/namespaces/default/configmaps?watch=true", nil)
	watchResp, err := client.Do(watchReq)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WaitWatchers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	_ = watchResp.Body.Close()
	s.Close()
	srv.Close()
	client.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines leaked: baseline=%d now=%d", baseline, runtime.NumGoroutine())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
