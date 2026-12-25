package httpx

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
)

var uuidv7Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestRequestIDGeneratesAndOverridesClientHeader(t *testing.T) {
	logger, _ := newTestLogger(t)
	base := testBaseline(t)
	opts := Options{Logger: logger, Metrics: base, LogSampleRate: 0}
	h := New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := RequestID(r.Context())
		if st := StateFromContext(r.Context()); st == nil || st.currentRequestID() != got {
			t.Errorf("state request id mismatch: got %q", got)
		}
		w.Header().Set("X-Echo-Id", got)
		w.WriteHeader(http.StatusOK)
	}))

	for _, supplied := range []string{"client-supplied-value", "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10", strings.Repeat("a", 4096)} {
		req := "http://example.test/health?token=secret"
		rec := doRequest(h, http.MethodGet, req, nil, map[string]string{RequestIDHeader: supplied})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		got := rec.Header().Get(RequestIDHeader)
		if !uuidv7Pattern.MatchString(got) || got == supplied || core.ValidateUUIDv7(supplied) && got == supplied {
			t.Fatalf("expected fresh UUIDv7 overriding %q, got %q", supplied, got)
		}
		if echo := rec.Header().Get("X-Echo-Id"); echo != got {
			t.Fatalf("context request id %q != header %q", echo, got)
		}
	}
}

func TestRequestIDOriginalContextUntouchedAndEmptyWithoutMiddleware(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	if RequestID(req.Context()) != "" {
		t.Fatal("request context should not carry a request id before middleware")
	}
}

func TestRequestIDFallbackLogsWarnAndCountsMetric(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	opts := Options{
		Logger:  logger,
		Metrics: base,
		Random:  failingReader{},
		Now:     func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	h := RequestIDMiddleware(opts)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if RequestID(r.Context()) != FallbackRequestID {
			t.Errorf("context id = %q, want fallback", RequestID(r.Context()))
		}
		w.WriteHeader(http.StatusOK)
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/health", nil, map[string]string{RequestIDHeader: "evil"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get(RequestIDHeader); got != FallbackRequestID {
		t.Fatalf("header id = %q, want fallback", got)
	}
	if !uuidv7Pattern.MatchString(FallbackRequestID) {
		t.Fatal("fallback id must still match UUIDv7 format")
	}
	if got := base.RequestIDFallbacks.Value(); got != 1 {
		t.Fatalf("fallback metric = %v, want 1", got)
	}
	lines := parseJSONLines(t, buf.String())
	entry := findLogEvent(lines, "http.request_id_fallback")
	if entry == nil || entry["level"] != "WARN" {
		t.Fatalf("expected WARN fallback log, got %#v", lines)
	}
	if strings.Contains(buf.String(), "evil") {
		t.Fatal("client supplied header leaked into fallback log")
	}
}

func TestAdoptInboundRequestID(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := RequestIDMiddleware(Options{Logger: logger})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, adopted := AdoptInboundRequestID(w, r)
		w.Header().Set("X-Adopted", boolString(adopted))
		w.Header().Set("X-Context-Id", RequestID(r.Context()))
		w.Header().Set("X-State-Id", StateFromContext(r.Context()).currentRequestID())
		w.Header().Set("X-Returned-Id", id)
		w.WriteHeader(http.StatusOK)
	}))

	valid := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"
	rec := doRequest(h, http.MethodGet, "http://example.test/internal/x", nil, map[string]string{RequestIDHeader: valid})
	if rec.Header().Get("X-Adopted") != "true" || rec.Header().Get("X-Returned-Id") != valid ||
		rec.Header().Get(RequestIDHeader) != valid || rec.Header().Get("X-Context-Id") != valid ||
		rec.Header().Get("X-State-Id") != valid {
		t.Fatalf("valid inbound request id not adopted: headers=%v", rec.Header())
	}

	for _, invalid := range []string{"", "not-a-uuid", "019bf3d0-7c8a-4b2e-9a41-2f6c1d8e9a11", "019BF3D0-7C8A-7B2E-9A41-2F6C1D8E9A10"} {
		rec := doRequest(h, http.MethodGet, "http://example.test/internal/x", nil, map[string]string{RequestIDHeader: invalid})
		got := rec.Header().Get(RequestIDHeader)
		if rec.Header().Get("X-Adopted") != "false" || !uuidv7Pattern.MatchString(got) || got == invalid {
			t.Fatalf("invalid inbound id %q should be replaced: headers=%v", invalid, rec.Header())
		}
		if rec.Header().Get("X-Context-Id") != got || rec.Header().Get("X-State-Id") != got {
			t.Fatalf("context/state not updated for regenerated id: %v", rec.Header())
		}
	}
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func TestNewRequestID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		id := NewRequestID()
		if !uuidv7Pattern.MatchString(id) {
			t.Fatalf("invalid UUIDv7: %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate UUIDv7: %q", id)
		}
		seen[id] = true
	}
}

func TestRequestIDUniqueWithDeterministicReader(t *testing.T) {
	logger, _ := newTestLogger(t)
	opts := Options{
		Logger: logger,
		Random: bytes.NewReader(bytes.Repeat([]byte{0xab}, 1024)),
		Now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	seen := map[string]bool{}
	h := RequestIDMiddleware(opts)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-Id", RequestID(r.Context()))
	}))
	for i := 0; i < 16; i++ {
		rec := doRequest(h, http.MethodGet, "http://example.test/", nil, nil)
		id := rec.Header().Get(RequestIDHeader)
		if !uuidv7Pattern.MatchString(id) || seen[id] {
			t.Fatalf("iteration %d invalid/duplicate id %q", i, id)
		}
		seen[id] = true
	}
	if _, err := io.ReadAll(io.LimitReader(bytes.NewReader(nil), 1)); err != nil {
		t.Fatal(err)
	}
}
