package payload

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSanitizeValidatesAndRedacts(t *testing.T) {
	out, err := Sanitize([]byte(`{
		"action": "image.pull",
		"password": "hunter2",
		"nested": {"api_token": "cnx_abcdefghijklmnopqrstuvwxyz", "note": "mail bob@example.com"},
		"count": 3,
		"ok": true
	}`), 0)
	if err != nil {
		t.Fatalf("Sanitize: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("invalid output JSON: %v", err)
	}
	if parsed["password"] != Redacted {
		t.Fatalf("password not redacted: %v", parsed["password"])
	}
	nested := parsed["nested"].(map[string]any)
	if nested["api_token"] != Redacted {
		t.Fatalf("nested token not redacted: %v", nested)
	}
	if strings.Contains(string(out), "bob@example.com") || strings.Contains(string(out), "hunter2") || strings.Contains(string(out), "cnx_") {
		t.Fatalf("sensitive value leaked: %s", out)
	}
	if parsed["count"] != float64(3) || parsed["ok"] != true {
		t.Fatalf("non-sensitive values changed: %s", out)
	}

	empty, err := Sanitize(nil, 0)
	if err != nil || string(empty) != "{}" {
		t.Fatalf("empty payload = %q, %v", empty, err)
	}
	const emptyObjectOverhead = len(`{"a":""}`)
	exact := `{"a":"` + strings.Repeat("x", DefaultMaxBytes-emptyObjectOverhead) + `"}`
	if len(exact) != DefaultMaxBytes {
		t.Fatalf("test payload length=%d, want %d", len(exact), DefaultMaxBytes)
	}
	outExact, err := Sanitize([]byte(exact), DefaultMaxBytes)
	if err != nil {
		t.Fatalf("exact-limit payload rejected: %v", err)
	}
	if len(outExact) > DefaultMaxBytes {
		t.Fatalf("exact-limit payload grew to %d bytes", len(outExact))
	}
	oversized := `{"a":"` + strings.Repeat("x", DefaultMaxBytes-emptyObjectOverhead+1) + `"}`
	if _, err := Sanitize([]byte(oversized), DefaultMaxBytes); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limit+1 error=%v, want ErrTooLarge", err)
	}
	for _, raw := range [][]byte{
		[]byte(`not-json`),
		[]byte(`{"a":1} trailing`),
		[]byte{'"', 0xff, '"'},
	} {
		if _, err := Sanitize(raw, 0); !errors.Is(err, ErrInvalidJSON) {
			t.Errorf("Sanitize(%q) error=%v, want ErrInvalidJSON", raw, err)
		}
	}
	if _, err := Sanitize([]byte(`{"a":"`+strings.Repeat("x", 70<<10)+`"}`), 0); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize error=%v, want ErrTooLarge", err)
	}
	if _, err := Sanitize([]byte(`{"a":"`+strings.Repeat("x", 100)+`"}`), 32); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("small limit error=%v, want ErrTooLarge", err)
	}
}

func TestStripReservedKeepsBusinessFields(t *testing.T) {
	raw := []byte(`{
		"image": "nginx:latest",
		"_containix_idempotency": {"version":1,"key_hash":"abc","fingerprint":"def"},
		"_containix_other": 1,
		"nested": {"_containix_keep": true}
	}`)
	out, err := StripReserved(raw)
	if err != nil {
		t.Fatalf("StripReserved: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["image"] != "nginx:latest" {
		t.Fatalf("business field lost: %s", out)
	}
	if _, ok := parsed["_containix_idempotency"]; ok {
		t.Fatalf("reserved key kept: %s", out)
	}
	if _, ok := parsed["_containix_other"]; ok {
		t.Fatalf("reserved key kept: %s", out)
	}
	if nested, ok := parsed["nested"].(map[string]any); !ok || nested["_containix_keep"] != true {
		t.Fatalf("nested key should be preserved: %s", out)
	}
	if got, err := StripReserved(nil); err != nil || string(got) != "{}" {
		t.Fatalf("empty StripReserved = %q, %v", got, err)
	}
	if got, err := StripReserved([]byte(`[1,2]`)); err != nil || string(got) != "[1,2]" {
		t.Fatalf("array StripReserved = %q, %v", got, err)
	}
	if _, err := StripReserved([]byte(`{bad`)); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("invalid JSON error=%v", err)
	}
}
