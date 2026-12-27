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
		"containix\x00.owner",
		"containix\n.owner",
		"containix\t.owner",
		"containix .owner",
		"containix\u00a0.owner",
		"containix\u200b.owner",
		"containix\u2060.owner",
		"containix\u00ad.owner",
		"\ufeffcontainix.owner",
		"\u200bcontainix.owner",
		"com.docker.compose\x00.project",
		"com.docker.compose\n.project",
		"com.docker.compose .project",
		"com.docker.compose\u200b.project",
		"\ufeffcom.docker.compose.project",
		"Containix\u200b.Owner",
		"containix\n.\u200bowner",
		"con tainix.owner",
		// 字面量/多层转义与代理对形式（#59 authzadmin 反例全集）。
		"containix\\u0000.owner",
		"containix\\u200b.owner",
		"containix\\\\u200b.owner",
		"\\u0063ontainix.owner",
		"\\u0063ontainix\\u200b.owner",
		"\\ufeffcom.docker.compose.project",
		"com.docker.compose\\u200b.project",
	}
	for _, key := range reserved {
		if !IsReservedLabel(key) {
			t.Errorf("IsReservedLabel(%q) = false, want true", key)
		}
	}
	allowed := []string{
		"",
		"app",
		"tier",
		"app.kubernetes.io/name",
		"com.example.containix.owner",
		"foo.containix.owner",
		"mycontainix.owner",
		"containixx.owner",
		"containix_owner",
		"com.docker.compose2.project",
		"com.docker.composex.project",
		"my.com.docker.compose.project",
		"org.opencontainers.image.title",
		" org.opencontainers.image.title ",
		"team",
		"label",
		"my app label",
		"app containix.owner",
		"\x00safe",
		"contains.owner",
		"containix\\q.owner",
	}
	for _, key := range allowed {
		if IsReservedLabel(key) {
			t.Errorf("IsReservedLabel(%q) = true, want false", key)
		}
	}
}

func TestStripReservedLabelsCopiesAndRemovesNamespace(t *testing.T) {
	in := map[string]string{
		"containix.owner_id":             "forged-user",
		"Containix.Owner":                "forged",
		"com.docker.compose.project":     "forged-project",
		"COM.DOCKER.COMPOSE.service":     "forged-service",
		"\tcontainix.permission":         "environment:manage",
		"app.kubernetes.io/part-of":      "containix",
		"traefik.http.routers.api":       "true",
		"com.docker.compose2.ignored":    "keep",
		"containixx.owner.also-ignored":  "keep2",
		"containix\u200b.owner":          "forged-invisible",
		"com.docker.compose\x00.project": "forged-compose-invisible",
		"\x00safe":                       "keep-invisible",
		"containix\\u200b.owner":         "forged-literal-escape",
		"containix\\\\u200b.owner":       "forged-double-escape",
		"\\u0063ontainix.owner":          "forged-unicode-prefix",
		"com.docker.compose\\u200b.proj": "forged-compose-escape",
		"app\\u200b":                     "keep-escaped-nonreserved",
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
		"\x00safe":                      "keep-invisible",
		"app\\u200b":                    "keep-escaped-nonreserved",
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

func TestStripReservedNestedTypedMapsAndSlices(t *testing.T) {
	// 任意 typed map/slice 递归剥离，保留具体类型且不修改输入。
	typed := map[string]map[string]string{
		"keep-group": {
			"containix.owner":                "forged",
			"containix\u200b.owner_id":       "forged-invisible",
			"COM.DOCKER.COMPOSE.service":     "forged-svc",
			"com.docker.compose\x00.project": "forged-compose",
			"safe":                           "v",
		},
		"containix\u200b.group": {"safe": "removed-group"},
	}
	cleanedTyped, ok := StripReservedNested(typed).(map[string]map[string]string)
	if !ok || reflect.TypeOf(cleanedTyped) != reflect.TypeOf(typed) {
		t.Fatalf("typed map type changed: %T", StripReservedNested(typed))
	}
	if len(cleanedTyped) != 1 || !reflect.DeepEqual(cleanedTyped["keep-group"], map[string]string{"safe": "v"}) {
		t.Fatalf("typed map cleaned = %#v", cleanedTyped)
	}
	if len(typed["keep-group"]) != 5 || typed["containix\u200b.group"]["safe"] != "removed-group" {
		t.Fatalf("typed map input mutated: %#v", typed)
	}

	deepTyped := map[string]map[string]map[string]string{
		"outer": {
			"inner": {
				"containix.owner": "forged",
				"safe":            "kept",
			},
			"com.docker.compose\u200b.project": {"safe": "removed"},
		},
	}
	cleanedDeep, ok := StripReservedNested(deepTyped).(map[string]map[string]map[string]string)
	if !ok {
		t.Fatalf("deep typed map type changed: %T", StripReservedNested(deepTyped))
	}
	if len(cleanedDeep) != 1 || len(cleanedDeep["outer"]) != 1 || !reflect.DeepEqual(cleanedDeep["outer"]["inner"], map[string]string{"safe": "kept"}) {
		t.Fatalf("deep typed map cleaned = %#v", cleanedDeep)
	}

	sliceTyped := []map[string]any{
		{
			"containix.owner": "forged",
			"nested": map[string]any{
				"com.docker.compose.service": "forged-svc",
				"keep":                       true,
			},
		},
		{"\ufeffcontainix.owner": "forged-bom", "safe": "ok"},
	}
	cleanedSlice, ok := StripReservedNested(sliceTyped).([]map[string]any)
	if !ok || reflect.TypeOf(cleanedSlice) != reflect.TypeOf(sliceTyped) {
		t.Fatalf("typed slice type changed: %T", StripReservedNested(sliceTyped))
	}
	if len(cleanedSlice) != 2 || len(cleanedSlice[0]) != 1 || len(cleanedSlice[1]) != 1 || cleanedSlice[1]["safe"] != "ok" {
		t.Fatalf("typed slice cleaned = %#v", cleanedSlice)
	}
	nested := cleanedSlice[0]["nested"].(map[string]any)
	if len(nested) != 1 || nested["keep"] != true {
		t.Fatalf("typed slice nested map = %#v", nested)
	}
	if _, exists := sliceTyped[0]["containix.owner"]; !exists {
		t.Fatal("typed slice input mutated")
	}

	// []map[string]string 与 []string 保持类型。
	mapsSlice := []map[string]string{{"containix.owner": "x", "safe": "y"}}
	cleanedMaps, ok := StripReservedNested(mapsSlice).([]map[string]string)
	if !ok || len(cleanedMaps) != 1 || !reflect.DeepEqual(cleanedMaps[0], map[string]string{"safe": "y"}) {
		t.Fatalf("[]map[string]string cleaned = %#v", cleanedMaps)
	}
	stringsSlice := []string{"a", "b"}
	cleanedStrings := StripReservedNested(stringsSlice).([]string)
	if !reflect.DeepEqual(cleanedStrings, stringsSlice) || &cleanedStrings[0] == &stringsSlice[0] {
		t.Fatalf("[]string copy invalid: %#v", cleanedStrings)
	}

	// pointer nesting 也递归并保持容器类型。
	ptr := &map[string]string{"containix.owner": "forged", "safe": "ptr"}
	cleanedPtr, ok := StripReservedNested(ptr).(*map[string]string)
	if !ok || !reflect.DeepEqual(*cleanedPtr, map[string]string{"safe": "ptr"}) || len(*ptr) != 2 {
		t.Fatalf("pointer nested strip = %#v input=%#v", cleanedPtr, ptr)
	}
}

func TestStripReservedJSONInvisibleKeys(t *testing.T) {
	raw := []byte(`{
		"containix\u200b.owner": "forged-zw",
		"\ufeffcontainix.owner": "forged-bom",
		"com.docker.compose\u0000.project": "forged-nul",
		"safe": "kept"
	}`)
	out, err := StripReservedJSON(raw)
	if err != nil {
		t.Fatalf("StripReservedJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 1 || parsed["safe"] != "kept" {
		t.Fatalf("invisible reserved keys not stripped: %s", out)
	}
}

func TestDecodeLabelEscapesSurrogatesAndMultilayer(t *testing.T) {
	cases := map[string]string{
		"containix\\u200b.owner":        "containix\u200b.owner",
		"containix\\\\u200b.owner":      "containix\u200b.owner",
		"containix\\\\\\\\u0000.owner":  "containix\x00.owner",
		"\\u0063ontainix.owner":         "containix.owner",
		"\\\\u0063ontainix.owner":       "containix.owner",
		"\\ud83d\\ude00":                "\U0001F600",
		"\\uD83D\\uDE00containix.owner": "\U0001F600containix.owner",
		"containix\\uD83D.owner":        "containix\uFFFD.owner",
		"containix\\q.owner":            "containix\\q.owner",
		"plain":                         "plain",
	}
	for in, want := range cases {
		if got := decodeLabelEscapes(in); got != want {
			t.Errorf("decodeLabelEscapes(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStripReservedJSONLiteralAndMultilayerEscapes(t *testing.T) {
	raw := []byte(`{
		"\u0063ontainix.owner": "forged-json-unicode",
		"containix\u200b.owner": "forged-json-zw",
		"containix\\u0000.owner": "forged-literal-nul",
		"containix\\\\u200b.owner": "forged-double-layer",
		"\\u0063ontainix.owner": "forged-literal-prefix",
		"com.docker.compose\\u200b.project": "forged-literal-compose",
		"safe": "kept",
		"nested": {
			"containix\\\\u200b.owner": "forged-nested",
			"keep": true
		}
	}`)
	out, err := StripReservedJSON(raw)
	if err != nil {
		t.Fatalf("StripReservedJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal cleaned JSON: %v raw=%s", err, out)
	}
	if len(parsed) != 2 || parsed["safe"] != "kept" {
		t.Fatalf("literal/multilayer escaped reserved keys not stripped: %s", out)
	}
	nested, ok := parsed["nested"].(map[string]any)
	if !ok || len(nested) != 1 || nested["keep"] != true {
		t.Fatalf("nested literal escaped key not stripped: %s", out)
	}
	for _, forbidden := range []string{"forged", "containix", "com.docker.compose"} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("cleaned JSON leaked %q: %s", forbidden, out)
		}
	}
}

func TestStripReservedNestedInterfaceKeyedMaps(t *testing.T) {
	in := map[any]any{
		"containix.owner":                   "forged",
		"containix\\u200b.owner":            "forged-escaped",
		"\\u0063ontainix.owner":             "forged-prefix-escaped",
		"com.docker.compose\\u0000.project": "forged-compose",
		"safe": map[any]string{
			"com.docker.compose\\u200b.project": "forged-nested",
			"containix\\\\u200b.owner":          "forged-double",
			"app":                               "web",
		},
		42: "keep-int",
	}
	originalLen := len(in)
	cleaned, ok := StripReservedNested(in).(map[any]any)
	if !ok || reflect.TypeOf(cleaned) != reflect.TypeOf(in) {
		t.Fatalf("interface-keyed map type changed: %T", StripReservedNested(in))
	}
	if len(cleaned) != 2 {
		t.Fatalf("interface-keyed map cleaned = %#v, want only safe + int key", cleaned)
	}
	if cleaned[42] != "keep-int" {
		t.Fatalf("non-string interface key lost: %#v", cleaned)
	}
	nested, ok := cleaned["safe"].(map[any]string)
	if !ok || !reflect.DeepEqual(nested, map[any]string{"app": "web"}) {
		t.Fatalf("nested interface-keyed map = %#v type=%T", cleaned["safe"], cleaned["safe"])
	}
	if len(in) != originalLen || len(in["safe"].(map[any]string)) != 3 {
		t.Fatalf("interface-keyed input mutated: %#v", in)
	}

	direct := map[any]string{
		"containix\u200b.owner":  "forged",
		"app":                    "web",
		"containix\\u0000.owner": "forged-literal",
	}
	cleanedDirect, ok := StripReservedNested(direct).(map[any]string)
	if !ok || !reflect.DeepEqual(cleanedDirect, map[any]string{"app": "web"}) {
		t.Fatalf("direct interface-keyed map cleaned = %#v type=%T", cleanedDirect, cleanedDirect)
	}
	if len(direct) != 3 {
		t.Fatalf("direct interface-keyed input mutated: %#v", direct)
	}
}

func mapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
