package core

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestMillisFormatParse(t *testing.T) {
	const s = "2026-12-25T09:00:00.000Z"
	m, err := ParseRFC3339Millis(s)
	if err != nil {
		t.Fatal(err)
	}
	if m.Format() != s || m.String() != s {
		t.Fatalf("format = %q / %q", m.Format(), m.String())
	}
	if m.Time().Location() != time.UTC {
		t.Fatal("time is not UTC")
	}
	withMs, err := ParseRFC3339Millis("2026-12-25T09:00:00.123Z")
	if err != nil || withMs != m.Add(123*time.Millisecond) {
		t.Fatalf("ms parse = %d, %v", withMs, err)
	}
	for _, bad := range []string{
		"", "2026-12-25T09:00:00Z", "2026-12-25T09:00:00.12Z",
		"2026-12-25T09:00:00.000+00:00", "2026-12-25t09:00:00.000Z",
		"2026-13-25T09:00:00.000Z", "2026-12-25T09:00:00.000z",
		"2026-12-25T09:00:00.000Z ",
	} {
		if _, err := ParseRFC3339Millis(bad); !errors.Is(err, ErrInvalidTimestamp) {
			t.Errorf("ParseRFC3339Millis(%q) err = %v, want ErrInvalidTimestamp", bad, err)
		}
	}
}

func TestMillisZeroSemantics(t *testing.T) {
	var zero Millis
	if !zero.IsZero() || zero.String() != "" || zero.Format() != "1970-01-01T00:00:00.000Z" {
		t.Fatalf("zero semantics broken: %q / %q", zero.String(), zero.Format())
	}
	raw, err := json.Marshal(zero)
	if err != nil || string(raw) != "null" {
		t.Fatalf("zero JSON = %s, %v", raw, err)
	}
	var decoded Millis = 123
	if err := json.Unmarshal(raw, &decoded); err != nil || !decoded.IsZero() {
		t.Fatalf("null decode = %d, %v", decoded, err)
	}
	m := Millis(1769322085514)
	raw, err = json.Marshal(m)
	if err != nil || string(raw) != `"2026-01-25T06:21:25.514Z"` {
		t.Fatalf("millis JSON = %s, %v", raw, err)
	}
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded != m {
		t.Fatalf("roundtrip = %d, %v", decoded, err)
	}
	for _, bad := range []string{`123`, `"2026-12-25T09:00:00Z"`, `{}`, `true`} {
		if err := json.Unmarshal([]byte(bad), &decoded); !errors.Is(err, ErrInvalidTimestamp) {
			t.Errorf("UnmarshalJSON(%s) accepted: %v", bad, err)
		}
	}
}

func TestMillisCompareAddAndSQL(t *testing.T) {
	a := Millis(1000)
	b := Millis(2000)
	if a.Compare(b) != -1 || b.Compare(a) != 1 || a.Compare(1000) != 0 {
		t.Fatal("compare broken")
	}
	if a.Add(500*time.Millisecond) != 1500 || a.Add(1500*time.Millisecond) != 2500 {
		t.Fatal("add broken")
	}
	v, err := b.Value()
	if err != nil || v != int64(2000) {
		t.Fatalf("Value = %v, %v", v, err)
	}
	var scanned Millis
	for _, src := range []any{int64(2000), []byte("2000"), "2000", nil} {
		if err := scanned.Scan(src); err != nil {
			t.Fatalf("Scan(%v) = %v", src, err)
		}
	}
	if scanned != ZeroMillis {
		t.Fatalf("Scan(nil) = %d", scanned)
	}
	if err := scanned.Scan("2000ms"); !errors.Is(err, ErrInvalidMillisValue) {
		t.Fatalf("Scan invalid = %v", err)
	}
	if err := scanned.Scan(3.14); !errors.Is(err, ErrInvalidMillisValue) {
		t.Fatalf("Scan float = %v", err)
	}
	if got, err := ParseMillis("-42"); err != nil || got != -42 {
		t.Fatalf("ParseMillis(-42) = %d, %v", got, err)
	}
	if _, err := ParseMillis("+42"); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("ParseMillis(+42) accepted")
	}
}
