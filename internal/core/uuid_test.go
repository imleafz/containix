package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"
)

func TestParseUUIDv7(t *testing.T) {
	const valid = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"
	id, err := ParseUUIDv7(valid)
	if err != nil {
		t.Fatalf("ParseUUIDv7(%q) = %v", valid, err)
	}
	if got := id.String(); got != valid {
		t.Fatalf("String() = %q, want %q", got, valid)
	}
	if id.Version() != 7 || id.Variant() != 0x80 {
		t.Fatalf("version=%d variant=%#x", id.Version(), id.Variant())
	}
	if got := id.Time(); got != 1769322085514 {
		t.Fatalf("embedded time = %d, want 1769322085514", got)
	}

	cases := []string{
		"",
		"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a1",        // 短
		"019BF3D0-7C8A-7B2E-9A41-2F6C1D8E9A10",       // 大写
		"019bf3d0-7c8a-1b2e-9a41-2f6c1d8e9a10",       // 非 v7
		"019bf3d0-7c8a-7b2e-0a41-2f6c1d8e9a10",       // 非 RFC 变体
		"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a1g",       // 非法字符
		"019bf3d07c8a7b2e9a412f6c1d8e9a10",           // 无连字符
		"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10/extra", // 尾随
	}
	for _, s := range cases {
		if ValidateUUIDv7(s) {
			t.Errorf("ValidateUUIDv7(%q) = true, want false", s)
		}
	}
}

func TestUUIDv7DefaultClockTracksCurrentTime(t *testing.T) {
	before := time.Now().UnixMilli()
	first, err := NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().UnixMilli()
	if ms := int64(first.Time()); ms < before || ms > after {
		t.Fatalf("default clock frozen: generated ms=%d, current window [%d,%d]", ms, before, after)
	}
	time.Sleep(5 * time.Millisecond)
	second, err := NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if second.Time() <= first.Time() {
		t.Fatalf("default clock did not advance: %d <= %d", second.Time(), first.Time())
	}
}

func TestUUIDv7NewAndJSON(t *testing.T) {
	id, err := NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidateUUIDv7(id.String()) {
		t.Fatalf("generated invalid UUIDv7: %s", id)
	}
	data, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `"`+id.String()+`"` {
		t.Fatalf("json = %s", data)
	}
	var decoded UUID
	if err := json.Unmarshal(data, &decoded); err != nil || decoded != id {
		t.Fatalf("unmarshal = %v, %v", decoded, err)
	}
	if err := json.Unmarshal([]byte(`"019bf3d0-7c8a-1b2e-9a41-2f6c1d8e9a10"`), &decoded); !errors.Is(err, ErrInvalidUUID) {
		t.Fatalf("non-v7 JSON accepted: %v", err)
	}
	if err := json.Unmarshal([]byte(`123`), &decoded); !errors.Is(err, ErrInvalidUUID) {
		t.Fatalf("non-string JSON accepted: %v", err)
	}
}

func TestUUIDv7MonotonicAndClockRollback(t *testing.T) {
	var ms int64 = 1_700_000_000_000
	clock := func() int64 { return ms }
	g := NewGenerator(clock, bytes.NewReader(make([]byte, 1024)))
	prev, err := g.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		cur, err := g.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if cur.Compare(prev) <= 0 {
			t.Fatalf("not monotonic at %d: %s <= %s", i, cur, prev)
		}
		prev = cur
	}
	// 时间前进：生成新的随机位，仍严格单调。
	ms += 1000
	after, err := g.Generate()
	if err != nil || after.Compare(prev) <= 0 {
		t.Fatalf("timestamp advance failed: %v, %v", after, err)
	}
	if after.Time() != Millis(ms) {
		t.Fatalf("embedded ms = %d, want %d", after.Time(), ms)
	}
	// 时钟回退：沿用上次毫秒并继续递增随机位，保证单调。
	ms -= 5000
	for i := 0; i < 50; i++ {
		cur, err := g.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if cur.Compare(prev) <= 0 {
			t.Fatalf("clock rollback broke monotonicity at %d", i)
		}
		if cur.Time() != after.Time() {
			t.Fatalf("rollback changed timestamp: %d", cur.Time())
		}
		prev = cur
	}
}

func TestUUIDv7RandomCarry(t *testing.T) {
	var ms int64 = 1_700_000_000_000
	g := NewGenerator(func() int64 { return ms }, bytes.NewReader(make([]byte, 10)))
	if _, err := g.Generate(); err != nil {
		t.Fatal(err)
	}
	// 逼近 74 位随机空间上界：先进位到 rand_a（同一毫秒），再进位到毫秒。
	g.randA = maxRandA - 1
	g.randB = maxRandB
	before, err := g.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if before.Time() != Millis(ms) || g.randA != maxRandA || g.randB != 0 {
		t.Fatalf("rand_a carry failed: time=%d a=%d b=%d", before.Time(), g.randA, g.randB)
	}
	g.randA = maxRandA
	g.randB = maxRandB
	after, err := g.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if after.Compare(before) <= 0 || after.Time() != Millis(ms+1) {
		t.Fatalf("ms carry failed: before=%s after=%s", before, after)
	}
}

func TestUUIDv7GeneratorConcurrent(t *testing.T) {
	g := NewGenerator(time.Now().UnixMilli, nil)
	const workers, per = 8, 200
	results := make(chan UUID, workers*per)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				id, err := g.Generate()
				if err != nil {
					t.Error(err)
					return
				}
				results <- id
			}
		}()
	}
	wg.Wait()
	close(results)
	seen := make(map[UUID]bool)
	for id := range results {
		if seen[id] {
			t.Fatalf("duplicate UUID %s", id)
		}
		if id.Version() != 7 || id.Variant() != 0x80 {
			t.Fatalf("invalid concurrent UUID %s", id)
		}
		seen[id] = true
	}
	if len(seen) != workers*per {
		t.Fatalf("got %d ids, want %d", len(seen), workers*per)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestUUIDv7RandomFailureFailClosed(t *testing.T) {
	g := NewGenerator(func() int64 { return 1 }, failingReader{})
	if _, err := g.Generate(); !errors.Is(err, ErrRandomSource) {
		t.Fatalf("expected ErrRandomSource, got %v", err)
	}
}

func TestUUIDv7TextMarshaler(t *testing.T) {
	id := MustUUIDv7()
	text, err := id.MarshalText()
	if err != nil || string(text) != id.String() {
		t.Fatalf("MarshalText = %q, %v", text, err)
	}
	var decoded UUID
	if err := decoded.UnmarshalText(text); err != nil || decoded != id {
		t.Fatalf("UnmarshalText = %v, %v", decoded, err)
	}
	if err := decoded.UnmarshalText([]byte(fmt.Sprintf("%d", 1))); !errors.Is(err, ErrInvalidUUID) {
		t.Fatalf("invalid text accepted: %v", err)
	}
}
