package authzadmin_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/objectmeta"
)

func TestReservedObjectLabelNormalizationAndRoots(t *testing.T) {
	reserved := []string{
		"containix\x00.owner",
		"containix\n.owner",
		"containix .owner",
		"containix\u00a0.owner",
		"containix\u200b.owner",
		"containix\u2060.owner",
		"containix\u00ad.owner",
		"\ufeffcontainix.owner",
		"\u200bcontainix.owner",
		"com.docker.compose\x00.project",
		"com.docker.compose\u200b.project",
		"\ufeffcom.docker.compose.project",
		"containix",
		"com.docker.compose",
		"CONTAINIX.Owner",
		"Com.Docker.Compose.Service",
		"containix\n.\u200bowner",
		"con tainix.owner",
		"containix\\u0000.owner",
		"containix\\u200b.owner",
		"\\u0063ontainix.owner",
		"\\ufeffcom.docker.compose.project",
	}
	for _, key := range reserved {
		if !authzadmin.IsReservedObjectLabel(key) {
			t.Errorf("IsReservedObjectLabel(%q) = false, want true", key)
		}
		if !authzadmin.IsReservedLabel(key) {
			t.Errorf("IsReservedLabel(%q) = false, want true", key)
		}
	}
	positive := []string{
		"app",
		"tier",
		"containix2.owner",
		"containix_owner",
		"foo.containix.owner",
		"com.docker.composex.project",
		"my.com.docker.compose.project",
		" org.opencontainers.image.title ",
	}
	for _, key := range positive {
		if authzadmin.IsReservedObjectLabel(key) {
			t.Errorf("IsReservedObjectLabel(%q) = true, want false", key)
		}
	}
	if !authzadmin.HasReservedObjectLabel(map[string]string{"app": "web", "containix\u200b.owner": "x"}) {
		t.Fatal("HasReservedObjectLabel missed invisible reserved key")
	}
	if authzadmin.HasReservedObjectLabel(map[string]string{"app": "web"}) {
		t.Fatal("HasReservedObjectLabel false positive")
	}
}

func TestStripReservedLabelsPreservesNonReservedKeysAndInput(t *testing.T) {
	input := map[string]string{
		"containix.owner":              "x",
		"\ufeffcom.docker.compose.x":   "y",
		" com.docker.compose ":         "root",
		"app":                          "web",
		" org.opencontainers.image.id": "img",
	}
	out := authzadmin.StripReservedLabels(input)
	want := map[string]string{"app": "web", " org.opencontainers.image.id": "img"}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("StripReservedLabels = %#v, want %#v", out, want)
	}
	if len(input) != 5 {
		t.Fatalf("StripReservedLabels mutated input: %#v", input)
	}
	if empty := authzadmin.StripReservedLabels(nil); empty == nil || len(empty) != 0 {
		t.Fatalf("nil labels = %#v, want non-nil empty map", empty)
	}
}

func TestStripReservedNestedTypedMapsSlicesAndJSON(t *testing.T) {
	typed := map[string]map[string]string{
		"containix.owner": {"x": "y"},
		"svc": {
			"app":                          "web",
			"containix\u200b.owner":        "evil",
			"com.docker.compose\n.project": "proj",
		},
	}
	cleanedTyped, ok := authzadmin.StripReservedNested(typed).(map[string]map[string]string)
	if !ok {
		t.Fatalf("typed type changed: %T", authzadmin.StripReservedNested(typed))
	}
	if _, exists := cleanedTyped["containix.owner"]; exists {
		t.Fatalf("typed top-level reserved key survived: %#v", cleanedTyped)
	}
	if !reflect.DeepEqual(cleanedTyped["svc"], map[string]string{"app": "web"}) {
		t.Fatalf("typed nested = %#v", cleanedTyped["svc"])
	}
	if len(typed["svc"]) != 3 {
		t.Fatalf("input nested map mutated: %#v", typed)
	}

	deepTyped := map[string]map[string]map[string]string{
		"outer": {"inner": {"app": "ok", "containix.owner": "x", "\u200bcom.docker.compose.project": "p"}},
	}
	cleanedDeep, ok := authzadmin.StripReservedNested(deepTyped).(map[string]map[string]map[string]string)
	if !ok || !reflect.DeepEqual(cleanedDeep["outer"]["inner"], map[string]string{"app": "ok"}) {
		t.Fatalf("deep typed result = %#v type=%T", cleanedDeep, authzadmin.StripReservedNested(deepTyped))
	}

	sliceTyped := []map[string]any{
		{"app": "web", "containix\u2060.owner": "x", "nested": map[string]any{"keep": 1, "com.docker.compose.project": "p"}},
		{"\ufeffcontainix.role": "admin", "svc": "api"},
	}
	cleanedSlice, ok := authzadmin.StripReservedNested(sliceTyped).([]map[string]any)
	if !ok {
		t.Fatalf("slice type changed: %T", authzadmin.StripReservedNested(sliceTyped))
	}
	if len(cleanedSlice) != 2 || !reflect.DeepEqual(cleanedSlice[0]["nested"], map[string]any{"keep": 1}) {
		t.Fatalf("typed slice result = %#v", cleanedSlice)
	}
	if _, exists := cleanedSlice[1]["\ufeffcontainix.role"]; exists || cleanedSlice[1]["svc"] != "api" {
		t.Fatalf("typed slice second item = %#v", cleanedSlice[1])
	}
	if len(sliceTyped[0]) != 3 || len(sliceTyped[1]) != 2 {
		t.Fatalf("input slice mutated: %#v", sliceTyped)
	}

	mapsSlice := []map[string]string{{"app": "web", "containix.owner": "x"}}
	cleanedMaps, ok := authzadmin.StripReservedNested(mapsSlice).([]map[string]string)
	if !ok || !reflect.DeepEqual(cleanedMaps, []map[string]string{{"app": "web"}}) {
		t.Fatalf("[]map[string]string result = %#v type=%T", cleanedMaps, authzadmin.StripReservedNested(mapsSlice))
	}

	raw := []byte(`{
		"containix\u0000.owner": "x",
		"containix\u200b.owner": "x",
		"containix\\u2060.owner": "x",
		"\ufeffcom.docker.compose.project": "p",
		"app": "web",
		"nested": {"com.docker.compose.service": "svc", "containix.role": "admin", "keep": true},
		"items": [{"containix\u00ad.owner": "x", "name": "ok"}]
	}`)
	cleanedRaw, err := authzadmin.StripReservedJSON(raw)
	if err != nil {
		t.Fatalf("StripReservedJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(cleanedRaw, &parsed); err != nil {
		t.Fatalf("cleaned JSON invalid: %v (%s)", err, cleanedRaw)
	}
	if parsed["app"] != "web" {
		t.Fatalf("cleaned JSON lost app: %s", cleanedRaw)
	}
	for _, key := range []string{"containix\u0000.owner", "containix\u200b.owner", "containix\u2060.owner", "\ufeffcom.docker.compose.project", "com.docker.compose.service", "containix.role", "containix\u00ad.owner"} {
		if strings.Contains(string(cleanedRaw), key) {
			t.Fatalf("cleaned JSON still contains %q: %s", key, cleanedRaw)
		}
	}
	nested := parsed["nested"].(map[string]any)
	if nested["keep"] != true || len(nested) != 1 {
		t.Fatalf("nested JSON = %#v", nested)
	}
	items := parsed["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "ok" || len(items[0].(map[string]any)) != 1 {
		t.Fatalf("array JSON = %#v", items)
	}
	for _, bad := range [][]byte{[]byte(""), []byte("  "), []byte("{"), []byte(`{"a":1}{"b":2}`)} {
		if _, err := authzadmin.StripReservedJSON(bad); !errors.Is(err, authzadmin.ErrInvalidLabelJSON) {
			t.Errorf("StripReservedJSON(%q) error = %v, want ErrInvalidLabelJSON", bad, err)
		}
	}
}

func TestLabelHelpersMatchObjectmetaSingleSource(t *testing.T) {
	keys := []string{
		"containix.owner",
		"containix\u200b.owner",
		"containix\\u0000.owner",
		"\u0063ontainix.owner",
		"com.docker.compose\u200b.project",
		"app",
		"containix_owner",
		"my app label",
	}
	for _, key := range keys {
		if got, want := authzadmin.IsReservedLabel(key), objectmeta.IsReservedLabel(key); got != want {
			t.Errorf("IsReservedLabel(%q): authzadmin=%v objectmeta=%v", key, got, want)
		}
	}
	input := map[any]any{
		"containix\u200b.owner": "forged",
		"safe": map[any]string{
			"com.docker.compose\\u0000.project": "forged-nested",
			"app":                               "web",
		},
		42: "keep-int",
	}
	gotNested := authzadmin.StripReservedNested(input)
	wantNested := objectmeta.StripReservedNested(input)
	if !reflect.DeepEqual(gotNested, wantNested) {
		t.Fatalf("StripReservedNested parity mismatch: authzadmin=%#v objectmeta=%#v", gotNested, wantNested)
	}
	cleanedAuthz, err1 := authzadmin.StripReservedJSON([]byte(`{"containix\\u200b.owner":"x","app":"web"}`))
	cleanedObject, err2 := objectmeta.StripReservedJSON([]byte(`{"containix\\u200b.owner":"x","app":"web"}`))
	if (err1 != nil) != (err2 != nil) || string(cleanedAuthz) != string(cleanedObject) {
		t.Fatalf("StripReservedJSON parity mismatch: authzadmin=%s/%v objectmeta=%s/%v", cleanedAuthz, err1, cleanedObject, err2)
	}
}
