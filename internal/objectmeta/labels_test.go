package objectmeta

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestIsReservedLabel(t *testing.T) {
	reserved := []string{
		"containix.owner",
		"containix.owner_id",
		"Containix.Owner",
		"CONTAINIX.MANAGED",
		" com.docker.compose.project",
		"com.docker.compose.project.working_dir",
		"Com.Docker.Compose.service",
		"\tcom.docker.compose.config-hash",
		"\x00containix.role",
		"containix",
		"com.docker.compose",
		" containix. ",
	}
	for _, key := range reserved {
		if !IsReservedLabel(key) {
			t.Errorf("IsReservedLabel(%q) = false, want true", key)
		}
	}
	allowed := []string{
		"",
		"app.kubernetes.io/name",
		"com.example.containix.owner",
		"mycontainix.owner",
		"containixx.owner",
		"com.docker.compose2.project",
		"org.opencontainers.image.title",
		"team",
		"label",
	}
	for _, key := range allowed {
		if IsReservedLabel(key) {
			t.Errorf("IsReservedLabel(%q) = true, want false", key)
		}
	}
}

func TestStripReservedLabelsCopiesAndRemovesNamespace(t *testing.T) {
	in := map[string]string{
		"containix.owner_id":            "forged-user",
		"Containix.Owner":               "forged",
		"com.docker.compose.project":    "forged-project",
		"COM.DOCKER.COMPOSE.service":    "forged-service",
		"\tcontainix.permission":        "environment:manage",
		"app.kubernetes.io/part-of":     "containix",
		"traefik.http.routers.api":      "true",
		"com.docker.compose2.ignored":   "keep",
		"containixx.owner.also-ignored": "keep2",
	}
	original := make(map[string]string, len(in))
	for k, v := range in {
		original[k] = v
	}
	if !HasReservedLabel(in) {
		t.Fatal("HasReservedLabel = false, want true")
	}
	out := StripReservedLabels(in)
	want := map[string]string{
		"app.kubernetes.io/part-of":     "containix",
		"traefik.http.routers.api":      "true",
		"com.docker.compose2.ignored":   "keep",
		"containixx.owner.also-ignored": "keep2",
	}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("StripReservedLabels = %#v, want %#v", out, want)
	}
	if !reflect.DeepEqual(in, original) {
		t.Fatalf("StripReservedLabels mutated input: got %#v want %#v", in, original)
	}
	// 输出可安全再修改，不与输入共享数据。
	out["traefik.http.routers.api"] = "changed"
	if in["traefik.http.routers.api"] != "true" {
		t.Fatal("StripReservedLabels shared map storage with input")
	}
	if got := StripReservedLabels(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil input strip = %#v, want non-nil empty", got)
	}
	if HasReservedLabel(map[string]string{"safe": "value"}) {
		t.Fatal("HasReservedLabel false positive")
	}
}

func TestStripReservedNestedAndSerializationBoundary(t *testing.T) {
	in := map[string]any{
		"containix.owner": "forged",
		"labels": map[string]string{
			"containix.managed":          "true",
			"com.docker.compose.project": "p",
			"safe":                       "v",
		},
		"metadata": map[string]any{
			"Containix.Role": "platform_admin",
			"nested": map[string]any{
				"com.docker.compose.service": "svc",
				"keep":                       map[string]any{"x": 1},
			},
			"list": []any{
				map[string]any{"containix.owner": "forged", "ok": "yes"},
				"plain",
			},
		},
		"plain-list": []string{"a", "b"},
	}
	cleaned := StripReservedNested(in).(map[string]any)
	if _, exists := cleaned["containix.owner"]; exists {
		t.Fatal("top-level reserved key survived")
	}
	labels := cleaned["labels"].(map[string]string)
	if strings.Join(mapKeys(labels), ",") != "safe" {
		t.Fatalf("nested labels = %#v", labels)
	}
	metadata := cleaned["metadata"].(map[string]any)
	if _, exists := metadata["Containix.Role"]; exists {
		t.Fatal("mixed-case nested reserved key survived")
	}
	nested := metadata["nested"].(map[string]any)
	if _, exists := nested["com.docker.compose.service"]; exists {
		t.Fatal("deep nested reserved key survived")
	}
	if nested["keep"].(map[string]any)["x"] != 1 {
		t.Fatal("non-string nested value lost")
	}
	list := metadata["list"].([]any)
	if _, exists := list[0].(map[string]any)["containix.owner"]; exists {
		t.Fatal("array object reserved key survived")
	}
	// 原始输入必须保持不变。
	if _, exists := in["containix.owner"]; !exists {
		t.Fatal("StripReservedNested mutated input")
	}
	if _, exists := in["metadata"].(map[string]any)["Containix.Role"]; !exists {
		t.Fatal("StripReservedNested mutated nested input")
	}

	raw := []byte(`{
		"containix.owner": "forged",
		"\u0063ontainix.owner": "escaped-key",
		"nested": {
			"COM.DOCKER.COMPOSE.project": "forged",
			"items": [
				{"containix.permission": "environment:manage", "keep": 7},
				{"com.docker.compose.service": "svc"}
			],
			"safe": "value"
		},
		"unicode_value": "keep \u0063ontainix.owner text"
	}`)
	out, err := StripReservedJSON(raw)
	if err != nil {
		t.Fatalf("StripReservedJSON: %v", err)
	}
	got := string(out)
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal cleaned JSON: %v raw=%s", err, got)
	}
	for key := range parsed {
		if IsReservedLabel(key) {
			t.Fatalf("serialized cleaned JSON still has reserved key %q: %s", key, got)
		}
	}
	nested, ok := parsed["nested"].(map[string]any)
	if !ok || nested["safe"] != "value" {
		t.Fatalf("nested payload lost: %s", got)
	}
	items, ok := nested["items"].([]any)
	if !ok || len(items) != 2 || items[0].(map[string]any)["keep"] != float64(7) {
		t.Fatalf("nested items = %#v", nested["items"])
	}
	if len(items[1].(map[string]any)) != 0 {
		t.Fatalf("reserved-only nested item not stripped: %#v", items[1])
	}
	if parsed["unicode_value"] != "keep containix.owner text" {
		t.Fatalf("non-reserved string value changed: %v", parsed["unicode_value"])
	}
	if strings.Contains(got, "forged") || strings.Contains(got, "environment:manage") {
		t.Fatalf("reserved label payload leaked: %s", got)
	}
	for _, invalid := range []string{"", " ", "{", "{} {}", "[] junk", "null null"} {
		if _, err := StripReservedJSON([]byte(invalid)); !errors.Is(err, ErrInvalidLabelJSON) {
			t.Errorf("StripReservedJSON(%q) err = %v, want ErrInvalidLabelJSON", invalid, err)
		}
	}
	// 合法标量/数组也正常序列化。
	if out, err := StripReservedJSON([]byte(`[{"containix.a":1},{"b":2}]`)); err != nil || string(out) != `[{},{"b":2}]` {
		t.Fatalf("array strip = %s err=%v", out, err)
	}
}

func mapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
