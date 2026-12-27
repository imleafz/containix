package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Unix(1_700_000_000, 0)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newTestMetrics() *metrics.Baseline {
	return metrics.NewBaseline("test", "all", "1.27.5")
}

func preAuth(limiter *Limiter, meta httpx.RouteMeta, r *http.Request, info httpx.ClientInfo) httpx.RateLimitResult {
	if r == nil {
		r = httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	}
	if len(info.ClientIP) == 0 && info.PeerIP == nil {
		info.ClientIP = net.ParseIP("203.0.113.10")
	}
	return limiter.AllowPreAuth(context.Background(), r, meta, info)
}

func authMeta() httpx.RouteMeta {
	return httpx.RouteMeta{
		RateLimit: httpx.MetaRateLimitAuth,
		Auth:      httpx.MetaAuthPublic,
		Method:    http.MethodGet,
		Path:      "/api/v1/auth/csrf",
	}
}

func authPostMeta() httpx.RouteMeta {
	return httpx.RouteMeta{
		RateLimit: httpx.MetaRateLimitAuth,
		Auth:      httpx.MetaAuthPublic,
		Method:    http.MethodPost,
		Path:      "/api/v1/auth/login",
	}
}

func apiDefaultMeta() httpx.RouteMeta {
	return httpx.RouteMeta{
		RateLimit: httpx.MetaRateLimitAPIDefault,
		Auth:      httpx.MetaAuthSession,
		Method:    http.MethodGet,
		Path:      "/api/v1/items",
	}
}

func toolMeta() httpx.RouteMeta {
	return httpx.RouteMeta{
		RateLimit: httpx.MetaRateLimitTool,
		Auth:      httpx.MetaAuthAPIKey,
		Method:    http.MethodPost,
		Path:      "/api/v1/utils/git-test",
	}
}

func loginRequest(email string) *http.Request {
	body := `{"email":"` + email + `","password":"correct horse battery staple"}`
	r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestDefaultTierBurstRefillAndRetryAfter(t *testing.T) {
	t.Run("auth ip 20/min burst 20", func(t *testing.T) {
		clock := newFakeClock()
		base := newTestMetrics()
		limiter, err := New(Options{Now: clock.Now, Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/auth/csrf", nil)
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.5")}
		for i := 0; i < 20; i++ {
			if res := limiter.AllowPreAuth(context.Background(), r, authMeta(), info); !res.Allowed || res.Err != nil {
				t.Fatalf("request %d = %+v, want allowed", i+1, res)
			}
		}
		res := limiter.AllowPreAuth(context.Background(), r, authMeta(), info)
		if res.Allowed || res.Err != nil || res.RetryAfter != 3 {
			t.Fatalf("21st auth ip = %+v, want denied retry=3", res)
		}
		if got := base.RateLimitRejected.Value("auth_ip"); got != 1 {
			t.Fatalf("rejected auth_ip metric = %v, want 1", got)
		}
		clock.Advance(time.Second)
		if res := limiter.AllowPreAuth(context.Background(), r, authMeta(), info); res.Allowed || res.RetryAfter != 2 {
			t.Fatalf("after 1s = %+v, want denied retry=2", res)
		}
		clock.Advance(2 * time.Second)
		if res := limiter.AllowPreAuth(context.Background(), r, authMeta(), info); !res.Allowed {
			t.Fatalf("after 3s = %+v, want allowed", res)
		}
		if res := limiter.AllowPreAuth(context.Background(), r, authMeta(), info); res.Allowed || res.RetryAfter != 3 {
			t.Fatalf("after refill consume = %+v, want denied retry=3", res)
		}
	})

	t.Run("auth account 10/min burst 10", func(t *testing.T) {
		clock := newFakeClock()
		base := newTestMetrics()
		limiter, err := New(Options{Now: clock.Now, Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.6")}
		for i := 0; i < 10; i++ {
			r := loginRequest("user@example.com")
			if res := limiter.AllowPreAuth(context.Background(), r, authPostMeta(), info); !res.Allowed {
				t.Fatalf("login %d = %+v", i+1, res)
			}
		}
		r := loginRequest("user@example.com")
		res := limiter.AllowPreAuth(context.Background(), r, authPostMeta(), info)
		if res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("11th account request = %+v, want denied retry=6", res)
		}
		if got := base.RateLimitRejected.Value("auth_account"); got != 1 {
			t.Fatalf("rejected auth_account = %v, want 1", got)
		}
		clock.Advance(6 * time.Second)
		r = loginRequest("user@example.com")
		if res := limiter.AllowPreAuth(context.Background(), r, authPostMeta(), info); !res.Allowed {
			t.Fatalf("after 6s = %+v, want allowed", res)
		}
		r = loginRequest("user@example.com")
		if res := limiter.AllowPreAuth(context.Background(), r, authPostMeta(), info); res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("consume after refill = %+v, want denied retry=6", res)
		}
	})

	t.Run("api default 300/min burst 60", func(t *testing.T) {
		clock := newFakeClock()
		base := newTestMetrics()
		limiter, err := New(Options{Now: clock.Now, Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.7")}
		r := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/items", nil)
		for i := 0; i < 60; i++ {
			if res := preAuth(limiter, apiDefaultMeta(), r, info); !res.Allowed {
				t.Fatalf("request %d = %+v", i+1, res)
			}
		}
		res := preAuth(limiter, apiDefaultMeta(), r, info)
		if res.Allowed || res.RetryAfter != 1 {
			t.Fatalf("61st api request = %+v, want denied retry=1", res)
		}
		clock.Advance(199_999_999 * time.Nanosecond)
		if res := preAuth(limiter, apiDefaultMeta(), r, info); res.Allowed || res.RetryAfter != 1 {
			t.Fatalf("at 199.999999ms = %+v, want denied retry=1", res)
		}
		clock.Advance(time.Nanosecond)
		if res := preAuth(limiter, apiDefaultMeta(), r, info); !res.Allowed {
			t.Fatalf("at 200ms = %+v, want allowed", res)
		}
		if res := preAuth(limiter, apiDefaultMeta(), r, info); res.Allowed || res.RetryAfter != 1 {
			t.Fatalf("after consume = %+v, want denied retry=1", res)
		}
		// 长时间空闲后补充但绝不超过突发上限 60。
		clock.Advance(time.Hour)
		for i := 0; i < 60; i++ {
			if res := preAuth(limiter, apiDefaultMeta(), r, info); !res.Allowed {
				t.Fatalf("after idle refill request %d = %+v", i+1, res)
			}
		}
		if res := preAuth(limiter, apiDefaultMeta(), r, info); res.Allowed || res.RetryAfter != 1 {
			t.Fatalf("after idle cap = %+v, want denied retry=1", res)
		}
	})

	t.Run("tool 10/min burst 10", func(t *testing.T) {
		clock := newFakeClock()
		base := newTestMetrics()
		limiter, err := New(Options{Now: clock.Now, Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.8")}
		r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/utils/git-test", nil)
		for i := 0; i < 10; i++ {
			if res := preAuth(limiter, toolMeta(), r, info); !res.Allowed {
				t.Fatalf("tool request %d = %+v", i+1, res)
			}
		}
		res := preAuth(limiter, toolMeta(), r, info)
		if res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("11th tool = %+v, want denied retry=6", res)
		}
		if got := base.RateLimitRejected.Value("tool"); got != 1 {
			t.Fatalf("rejected tool = %v, want 1", got)
		}
		clock.Advance(6 * time.Second)
		if res := preAuth(limiter, toolMeta(), r, info); !res.Allowed {
			t.Fatalf("after 6s = %+v", res)
		}
	})
}

func TestRetryAfterCeilingBoundaries(t *testing.T) {
	clock := newFakeClock()
	limits := DefaultLimits()
	limits.AuthIP = TierLimit{PerMinute: 7, Burst: 1}
	limiter, err := New(Options{Limits: limits, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.9")}
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/auth/csrf", nil)
	if res := preAuth(limiter, authMeta(), r, info); !res.Allowed {
		t.Fatalf("first = %+v", res)
	}
	if res := preAuth(limiter, authMeta(), r, info); res.Allowed || res.RetryAfter != 9 {
		t.Fatalf("denied = %+v, want retry=9 (ceil(60/7))", res)
	}
	// 60e9 / 7 = 8,571,428,571.428... ns：差 1ns 时仍需 1 秒，补足时通过。
	clock.Advance(8_571_428_571 * time.Nanosecond)
	if res := preAuth(limiter, authMeta(), r, info); res.Allowed || res.RetryAfter != 1 {
		t.Fatalf("1ns short = %+v, want denied retry=1", res)
	}
	clock.Advance(time.Nanosecond)
	if res := preAuth(limiter, authMeta(), r, info); !res.Allowed {
		t.Fatalf("exact boundary = %+v, want allowed", res)
	}
}

func TestConcurrentBurstSameKey(t *testing.T) {
	clock := newFakeClock()
	limits := DefaultLimits()
	limits.APIDefault = TierLimit{PerMinute: 60, Burst: 50}
	base := newTestMetrics()
	limiter, err := New(Options{Limits: limits, Now: clock.Now, Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.20")}
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/items", nil)
	var allowed, denied, badRetry atomic.Int64
	var wg sync.WaitGroup
	const goroutines = 200
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := preAuth(limiter, apiDefaultMeta(), r, info)
			if res.Err != nil {
				t.Errorf("unexpected err: %v", res.Err)
				return
			}
			if res.Allowed {
				allowed.Add(1)
				return
			}
			denied.Add(1)
			if res.RetryAfter < 1 {
				badRetry.Add(1)
			}
			_ = limiter.Len()
		}()
	}
	wg.Wait()
	if allowed.Load() != 50 || denied.Load() != 150 || badRetry.Load() != 0 {
		t.Fatalf("allowed=%d denied=%d badRetry=%d, want 50/150/0", allowed.Load(), denied.Load(), badRetry.Load())
	}
	if limiter.Len() != 1 {
		t.Fatalf("buckets = %d, want 1", limiter.Len())
	}
	if got := base.RateLimitRejected.Value("api_default"); got != 150 {
		t.Fatalf("rejected = %v, want 150", got)
	}
}

func TestConcurrentPrincipalsAndKeys(t *testing.T) {
	clock := newFakeClock()
	limits := DefaultLimits()
	limits.APIDefault = TierLimit{PerMinute: 60, Burst: 10}
	limiter, err := New(Options{Limits: limits, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	meta := apiDefaultMeta()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		i := i
		wg.Add(2)
		go func() {
			defer wg.Done()
			var allowed int
			for j := 0; j < 20; j++ {
				res := limiter.AllowPrincipal(context.Background(), nil, meta, httpx.Principal{
					Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u", PrincipalID: "sess-" + string(rune('a'+i%8)),
				})
				if res.Allowed {
					allowed++
				}
			}
			if allowed > 10 {
				t.Errorf("principal allowed %d > burst 10", allowed)
			}
		}()
		go func() {
			defer wg.Done()
			res := preAuth(limiter, meta, nil, httpx.ClientInfo{ClientIP: net.ParseIP("198.51.100.1")})
			if res.Err != nil {
				t.Errorf("ip preauth err: %v", res.Err)
			}
			_ = limiter.Len()
		}()
	}
	wg.Wait()
}

func TestExpiryCleanupAndLRUEviction(t *testing.T) {
	clock := newFakeClock()
	limits := DefaultLimits()
	limits.APIDefault = TierLimit{PerMinute: 1, Burst: 1}
	base := newTestMetrics()
	limiter, err := New(Options{
		Limits: limits, Now: clock.Now, Metrics: base, MaxBuckets: 3, IdleTTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/items", nil)
	call := func(ip string) httpx.RateLimitResult {
		return preAuth(limiter, apiDefaultMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP(ip)})
	}
	if !call("198.51.100.1").Allowed || !call("198.51.100.2").Allowed || !call("198.51.100.3").Allowed {
		t.Fatal("initial three IPs should be allowed")
	}
	if limiter.Len() != 3 || base.RateLimitBuckets.Value() != 3 {
		t.Fatalf("buckets len=%d gauge=%v, want 3", limiter.Len(), base.RateLimitBuckets.Value())
	}
	// 访问第 1 个 IP 使其成为最近使用（当前被拒绝但会刷新 LRU 位置）。
	if res := call("198.51.100.1"); res.Allowed {
		t.Fatalf("second call to .1 = %+v, want denied", res)
	}
	// 新键 .4 触发 LRU 淘汰 .2（最久未使用），保留 .1/.3。
	if res := call("198.51.100.4"); !res.Allowed {
		t.Fatalf("new key .4 = %+v, want allowed", res)
	}
	if limiter.Len() != 3 || base.RateLimitBuckets.Value() != 3 {
		t.Fatalf("after eviction len=%d gauge=%v", limiter.Len(), base.RateLimitBuckets.Value())
	}
	if got := base.RateLimitEvictions.Value(); got != 1 {
		t.Fatalf("evictions = %v, want 1", got)
	}
	// .1 仍在桶中（应被拒绝），.2 已被淘汰（重新建满桶应被允许）。
	if res := call("198.51.100.1"); res.Allowed {
		t.Fatalf(".1 should still be rate limited: %+v", res)
	}
	if res := call("198.51.100.2"); !res.Allowed {
		t.Fatalf("evicted .2 should get fresh bucket: %+v", res)
	}
	if got := base.RateLimitEvictions.Value(); got != 2 {
		t.Fatalf("evictions = %v, want 2", got)
	}

	// 空闲达到 10 分钟后，旧桶在下一个请求时被清理，桶状态重置为满突发。
	clock.Advance(DefaultIdleTTL)
	if res := call("198.51.100.1"); !res.Allowed {
		t.Fatalf("expired .1 should get fresh bucket: %+v", res)
	}
	if limiter.Len() != 1 || base.RateLimitBuckets.Value() != 1 {
		t.Fatalf("after expiry cleanup len=%d gauge=%v, want 1", limiter.Len(), base.RateLimitBuckets.Value())
	}
	if got := base.RateLimitEvictions.Value(); got != 2 {
		t.Fatalf("expiry cleanup must not count as LRU eviction: %v", got)
	}

	// 突发容量在过期重建后恢复为 2：两次允许，第三次拒绝。
	limits.APIDefault = TierLimit{PerMinute: 1, Burst: 2}
	limiter2, err := New(Options{Limits: limits, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if res := preAuth(limiter2, apiDefaultMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP("198.51.100.9")}); !res.Allowed {
			t.Fatalf("burst request %d = %+v", i+1, res)
		}
	}
	if res := preAuth(limiter2, apiDefaultMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP("198.51.100.9")}); res.Allowed {
		t.Fatalf("third request should deny: %+v", res)
	}
	clock.Advance(DefaultIdleTTL)
	for i := 0; i < 2; i++ {
		if res := preAuth(limiter2, apiDefaultMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP("198.51.100.9")}); !res.Allowed {
			t.Fatalf("post-expiry burst request %d = %+v", i+1, res)
		}
	}
	if res := preAuth(limiter2, apiDefaultMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP("198.51.100.9")}); res.Allowed {
		t.Fatalf("post-expiry over burst should deny: %+v", res)
	}
}

func TestAccountExtractionValidationAndBodyRestore(t *testing.T) {
	t.Run("valid json creates account bucket and restores body", func(t *testing.T) {
		clock := newFakeClock()
		limiter, err := New(Options{Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		body := `{"email":"User@Example.COM","password":"correct horse battery staple"}`
		r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json; charset=utf-8")
		if res := preAuth(limiter, authPostMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.30")}); !res.Allowed {
			t.Fatalf("valid login preauth = %+v", res)
		}
		if limiter.Len() != 2 {
			t.Fatalf("buckets = %d, want 2 (ip+account)", limiter.Len())
		}
		restored, err := io.ReadAll(r.Body)
		if err != nil || string(restored) != body {
			t.Fatalf("body not restored: %q err=%v", restored, err)
		}
		_ = r.Body.Close()
	})

	t.Run("normalized email shares account bucket", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 100, Burst: 100}
		limits.AuthAccount = TierLimit{PerMinute: 10, Burst: 1}
		limiter, err := New(Options{Limits: limits, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.31")}
		if res := preAuth(limiter, authPostMeta(), loginRequest("  USER@Example.COM  "), info); !res.Allowed {
			t.Fatalf("first = %+v", res)
		}
		res := preAuth(limiter, authPostMeta(), loginRequest("user@example.com"), info)
		if res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("normalized same account = %+v, want denied retry=6", res)
		}
		if limiter.Len() != 2 {
			t.Fatalf("buckets = %d, want 2", limiter.Len())
		}
	})

	t.Run("form email creates account bucket and restores body", func(t *testing.T) {
		clock := newFakeClock()
		limiter, err := New(Options{Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		body := "email=form%40example.com&password=secret"
		r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if res := preAuth(limiter, authPostMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.32")}); !res.Allowed {
			t.Fatalf("form preauth = %+v", res)
		}
		if limiter.Len() != 2 {
			t.Fatalf("buckets = %d, want 2", limiter.Len())
		}
		restored, _ := io.ReadAll(r.Body)
		if string(restored) != body {
			t.Fatalf("body = %q, want %q", restored, body)
		}
	})

	t.Run("duplicate form email uses first value", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 100, Burst: 100}
		limits.AuthAccount = TierLimit{PerMinute: 10, Burst: 1}
		limiter, err := New(Options{Limits: limits, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.34")}
		do := func(body string) httpx.RateLimitResult {
			r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res := preAuth(limiter, authPostMeta(), r, info)
			restored, _ := io.ReadAll(r.Body)
			if restored := string(restored); restored != body {
				t.Fatalf("body = %q, want %q", restored, body)
			}
			return res
		}
		body := "email=a%40example.com&email=b%40example.com"
		if res := do(body); !res.Allowed {
			t.Fatalf("first duplicate form = %+v", res)
		}
		if limiter.Len() != 2 {
			t.Fatalf("buckets = %d, want 2 (ip+first email account)", limiter.Len())
		}
		if res := do("email=a%40example.com"); res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("first form value should share account bucket: %+v", res)
		}
		if res := do("email=b%40example.com"); !res.Allowed {
			t.Fatalf("second form value is not the extracted identifier: %+v", res)
		}
	})

	overlong := strings.Repeat("a", int(MaxAuthBodyBytes)+100)
	cases := []struct {
		name        string
		contentType string
		body        []byte
		method      string
		wantIPs     int
	}{
		{"missing email", "application/json", []byte(`{"password":"x"}`), http.MethodPost, 1},
		{"bad format email", "application/json", []byte(`{"email":"not-an-email"}`), http.MethodPost, 1},
		{"non-string email", "application/json", []byte(`{"email":123}`), http.MethodPost, 1},
		{"invalid json", "application/json", []byte(`{"email":"user@example.com"`), http.MethodPost, 1},
		{"non-utf8 body", "application/json", []byte("{\"email\":\"user\xff@example.com\"}"), http.MethodPost, 1},
		{"overlong email", "application/json", []byte(`{"email":"` + strings.Repeat("a", 250) + `@example.com"}`), http.MethodPost, 1},
		{"over 64k body", "application/json", []byte(`{"email":"user@example.com","pad":"` + overlong + `"}`), http.MethodPost, 1},
		{"unsupported content type", "text/plain", []byte(`{"email":"user@example.com"}`), http.MethodPost, 1},
		{"GET body ignored", "application/json", []byte(`{"email":"user@example.com"}`), http.MethodGet, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			limiter, err := New(Options{Now: clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(tc.method, "https://app.example.com/api/v1/auth/login", bytes.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.contentType)
			res := preAuth(limiter, authPostMeta(), r, httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.33")})
			if !res.Allowed || res.Err != nil {
				t.Fatalf("preauth = %+v, want allowed", res)
			}
			if limiter.Len() != tc.wantIPs {
				t.Fatalf("buckets = %d, want %d (no account bucket)", limiter.Len(), tc.wantIPs)
			}
			restored, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read restored body: %v", err)
			}
			if !bytes.Equal(restored, tc.body) {
				t.Fatalf("restored body mismatch: got %d bytes want %d bytes", len(restored), len(tc.body))
			}
		})
	}
}

func TestAccountExtractionCaseInsensitiveAndDuplicateKeys(t *testing.T) {
	t.Run("mixed case keys share account bucket", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 1000, Burst: 1000}
		limiter, err := New(Options{Limits: limits, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.70")}
		do := func(body string) httpx.RateLimitResult {
			r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			return preAuth(limiter, authPostMeta(), r, info)
		}
		bodies := []string{
			`{"email":"victim@example.com","password":"x"}`,
			`{"EMAIL":"victim@example.com","password":"x"}`,
			`{"Email":"Victim@Example.COM","password":"x"}`,
			`{"eMaIl":"  victim@example.com  ","password":"x"}`,
			`{"email":"victim@example.com","EMAIL":"VICTIM@example.com","password":"x"}`,
		}
		for i := 0; i < 10; i++ {
			if res := do(bodies[i%len(bodies)]); !res.Allowed {
				t.Fatalf("request %d (%s) = %+v, want allowed", i+1, bodies[i%len(bodies)], res)
			}
		}
		if limiter.Len() != 2 {
			t.Fatalf("buckets = %d, want 2 (shared IP + one account bucket)", limiter.Len())
		}
		if res := do(`{"email":"victim@example.com","password":"x"}`); res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("11th mixed-case variant = %+v, want denied retry=6 (same account bucket)", res)
		}
	})

	t.Run("duplicate keys last value wins decoy then victim", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 100, Burst: 100}
		limits.AuthAccount = TierLimit{PerMinute: 10, Burst: 1}
		limiter, err := New(Options{Limits: limits, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.71")}
		do := func(body string) httpx.RateLimitResult {
			r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			return preAuth(limiter, authPostMeta(), r, info)
		}
		if res := do(`{"email":"decoy@example.com","EMAIL":"victim@example.com","password":"x"}`); !res.Allowed {
			t.Fatalf("decoy then victim first = %+v", res)
		}
		if res := do(`{"email":"victim@example.com","password":"x"}`); res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("victim should share bucket consumed by last-wins key: %+v", res)
		}
		if res := do(`{"email":"decoy@example.com","password":"x"}`); !res.Allowed {
			t.Fatalf("decoy was overwritten and must not share victim bucket: %+v", res)
		}
		if limiter.Len() != 3 {
			t.Fatalf("buckets = %d, want 3 (IP + victim + decoy)", limiter.Len())
		}
	})

	t.Run("duplicate keys last value wins victim then decoy", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 100, Burst: 100}
		limits.AuthAccount = TierLimit{PerMinute: 10, Burst: 1}
		limiter, err := New(Options{Limits: limits, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.74")}
		do := func(body string) httpx.RateLimitResult {
			r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			return preAuth(limiter, authPostMeta(), r, info)
		}
		if res := do(`{"email":"victim@example.com","EMAIL":"decoy@example.com","password":"x"}`); !res.Allowed {
			t.Fatalf("victim then decoy first = %+v", res)
		}
		if res := do(`{"email":"victim@example.com","password":"x"}`); !res.Allowed {
			t.Fatalf("victim was overwritten and must have a fresh bucket: %+v", res)
		}
		if res := do(`{"email":"victim@example.com","password":"x"}`); res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("victim second request = %+v, want denied retry=6", res)
		}
		if res := do(`{"email":"decoy@example.com","password":"x"}`); res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("decoy last-wins key should share its bucket: %+v", res)
		}
		if limiter.Len() != 3 {
			t.Fatalf("buckets = %d, want 3 (IP + victim + decoy)", limiter.Len())
		}
	})

	t.Run("concurrent mixed case across IPs", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 1000, Burst: 1000}
		base := newTestMetrics()
		limiter, err := New(Options{Limits: limits, Now: clock.Now, Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
		variants := []string{
			`{"email":"victim@example.com","password":"x"}`,
			`{"EMAIL":"victim@example.com","password":"x"}`,
			`{"Email":"Victim@Example.COM","password":"x"}`,
			`{"eMaIl":" victim@example.com ","password":"x"}`,
		}
		ips := []net.IP{net.ParseIP("203.0.113.75"), net.ParseIP("203.0.113.76")}
		var allowed, denied, badRetry atomic.Int64
		var wg sync.WaitGroup
		const total = 40
		for i := 0; i < total; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login",
					strings.NewReader(variants[i%len(variants)]))
				r.Header.Set("Content-Type", "application/json")
				res := limiter.AllowPreAuth(context.Background(), r, authPostMeta(), httpx.ClientInfo{ClientIP: ips[i%len(ips)]})
				if res.Err != nil {
					t.Errorf("unexpected err: %v", res.Err)
					return
				}
				if res.Allowed {
					allowed.Add(1)
					return
				}
				denied.Add(1)
				if res.RetryAfter != 6 {
					badRetry.Add(1)
				}
			}()
		}
		wg.Wait()
		if allowed.Load() != 10 || denied.Load() != 30 || badRetry.Load() != 0 {
			t.Fatalf("allowed=%d denied=%d badRetry=%d, want 10/30/0", allowed.Load(), denied.Load(), badRetry.Load())
		}
		if got := base.RateLimitRejected.Value("auth_account"); got != 30 {
			t.Fatalf("auth_account rejected = %v, want 30", got)
		}
		if limiter.Len() != 3 {
			t.Fatalf("buckets = %d, want 3 (2 IP + 1 shared account)", limiter.Len())
		}
	})

	t.Run("invalid utf8 in another field still counts valid email", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 100, Burst: 100}
		limits.AuthAccount = TierLimit{PerMinute: 10, Burst: 1}
		limiter, err := New(Options{Limits: limits, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.77")}
		body := []byte("{\"email\":\"utf8-other@example.com\",\"display_name\":\"bad\xffname\"}")
		r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if res := preAuth(limiter, authPostMeta(), r, info); !res.Allowed {
			t.Fatalf("non-utf8 other field preauth = %+v", res)
		}
		if limiter.Len() != 2 {
			t.Fatalf("buckets = %d, want 2 (valid email still creates account bucket)", limiter.Len())
		}
		restored, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(restored, body) {
			t.Fatalf("restored body mismatch: %q err=%v", restored, err)
		}
		if res := preAuth(limiter, authPostMeta(), loginRequest("utf8-other@example.com"), info); res.Allowed || res.RetryAfter != 6 {
			t.Fatalf("valid email after non-utf8 other field = %+v, want denied retry=6", res)
		}
	})

	t.Run("invalid utf8 in email creates no bucket", func(t *testing.T) {
		clock := newFakeClock()
		limits := DefaultLimits()
		limits.AuthIP = TierLimit{PerMinute: 100, Burst: 100}
		limits.AuthAccount = TierLimit{PerMinute: 10, Burst: 1}
		limiter, err := New(Options{Limits: limits, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.78")}
		body := []byte("{\"email\":\"user\xff@example.com\"}")
		r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if res := preAuth(limiter, authPostMeta(), r, info); !res.Allowed {
			t.Fatalf("non-utf8 email preauth = %+v", res)
		}
		if limiter.Len() != 1 {
			t.Fatalf("buckets = %d, want 1 (no account bucket for invalid identifier)", limiter.Len())
		}
		restored, _ := io.ReadAll(r.Body)
		if !bytes.Equal(restored, body) {
			t.Fatalf("restored body mismatch: %q", restored)
		}
		if res := preAuth(limiter, authPostMeta(), loginRequest("user@example.com"), info); !res.Allowed {
			t.Fatalf("valid email should have fresh bucket: %+v", res)
		}
		if limiter.Len() != 2 {
			t.Fatalf("buckets = %d, want 2 after valid email", limiter.Len())
		}
	})
}

func TestBucketKeysDoNotContainIdentitiesOrTokens(t *testing.T) {
	clock := newFakeClock()
	limiter, err := New(Options{Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.40")}
	_ = preAuth(limiter, authPostMeta(), loginRequest("secret.user@example.com"), info)
	_ = limiter.AllowPrincipal(context.Background(), nil, apiDefaultMeta(), httpx.Principal{
		Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "key-secret-id", PrincipalID: "key-secret-id",
	})
	_ = limiter.AllowAuthAccount(context.Background(), nil, httpx.RouteMeta{
		RateLimit: httpx.MetaRateLimitAuth, Auth: httpx.MetaAuthSession, Path: "/api/v1/profile/password",
	}, httpx.Principal{Method: httpx.AuthMethodSession, ActorID: "user-secret-id", PrincipalID: "session-secret-id"})

	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if len(limiter.buckets) != 4 {
		t.Fatalf("buckets = %d, want 4", len(limiter.buckets))
	}
	for key := range limiter.buckets {
		for _, forbidden := range []string{"secret.user", "example.com", "key-secret-id", "user-secret-id", "session-secret-id"} {
			if strings.Contains(key, forbidden) {
				t.Fatalf("bucket key leaks %q: %q", forbidden, key)
			}
		}
		if len(key) > 160 {
			t.Fatalf("bucket key too long (%d): %q", len(key), key)
		}
	}
}

func TestFailOpenMetricsAndConfigErrors(t *testing.T) {
	base := newTestMetrics()
	badClock := func() time.Time { return time.Unix(-1, 0) }
	limiter, err := New(Options{Now: badClock, Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	info := httpx.ClientInfo{ClientIP: net.ParseIP("203.0.113.50")}
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/items", nil)
	res := preAuth(limiter, apiDefaultMeta(), r, info)
	if !res.Allowed || !errors.Is(res.Err, ErrInvalidClock) {
		t.Fatalf("invalid clock = %+v, want fail-open ErrInvalidClock", res)
	}
	if got := base.RateLimitErrors.Value(); got != 1 {
		t.Fatalf("errors metric = %v, want 1", got)
	}
	res = preAuth(limiter, httpx.RouteMeta{RateLimit: "bogus"}, r, info)
	if !res.Allowed || !errors.Is(res.Err, ErrInvalidTier) {
		t.Fatalf("invalid tier = %+v, want fail-open ErrInvalidTier", res)
	}
	if got := base.RateLimitErrors.Value(); got != 2 {
		t.Fatalf("errors metric = %v, want 2", got)
	}

	var nilLimiter *Limiter
	if res := preAuth(nilLimiter, apiDefaultMeta(), r, info); !res.Allowed || !errors.Is(res.Err, ErrUnavailable) {
		t.Fatalf("nil limiter preauth = %+v", res)
	}
	if res := nilLimiter.AllowPrincipal(context.Background(), r, apiDefaultMeta(), httpx.Principal{Method: httpx.AuthMethodSession, PrincipalID: "s"}); !res.Allowed || !errors.Is(res.Err, ErrUnavailable) {
		t.Fatalf("nil limiter principal = %+v", res)
	}
	if res := nilLimiter.AllowAuthAccount(context.Background(), r, httpx.RouteMeta{RateLimit: httpx.MetaRateLimitAuth, Auth: httpx.MetaAuthSession}, httpx.Principal{Method: httpx.AuthMethodSession, ActorID: "u"}); !res.Allowed || !errors.Is(res.Err, ErrUnavailable) {
		t.Fatalf("nil limiter auth account = %+v", res)
	}

	// 配置非法启动期返回错误（组合根 fail-closed）。
	bad := DefaultLimits()
	bad.AuthIP.PerMinute = 0
	for _, opts := range []Options{
		{Limits: bad},
		{MaxBuckets: -1},
		{IdleTTL: -time.Second},
	} {
		if _, err := New(opts); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("New(%+v) err = %v, want ErrInvalidConfig", opts, err)
		}
	}

	// 低基数指标只带固定 tier 标签，不含 IP/邮箱/主体 ID。
	clock := newFakeClock()
	good, err := New(Options{Now: clock.Now, Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	_ = preAuth(good, authMeta(), r, info)
	for i := 0; i < 20; i++ {
		_ = preAuth(good, authMeta(), r, info)
	}
	exposed := base.Registry.Expose()
	for _, forbidden := range []string{"203.0.113.50", "user@example.com", "auth_ip=\"203"} {
		if strings.Contains(exposed, forbidden) {
			t.Fatalf("metrics exposition leaks %q:\n%s", forbidden, exposed)
		}
	}
	if got := base.RateLimitRejected.Value("auth_ip"); got != 1 {
		t.Fatalf("rejected auth_ip = %v, want 1", got)
	}
	if got := base.RateLimitRejected.Value("auth_account"); got != 0 {
		t.Fatalf("rejected auth_account = %v, want 0", got)
	}
}

func TestAllowPrincipalOnlyAPIAndAuthenticated(t *testing.T) {
	clock := newFakeClock()
	base := newTestMetrics()
	limiter, err := New(Options{Now: clock.Now, Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	meta := apiDefaultMeta()
	p := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "sess-1"}
	// 未认证主体不计数、不建桶。
	if res := limiter.AllowPrincipal(context.Background(), nil, meta, httpx.Principal{}); !res.Allowed || limiter.Len() != 0 {
		t.Fatalf("unauthenticated principal = %+v len=%d", res, limiter.Len())
	}
	// auth/exempt 档不叠加阶段二。
	if res := limiter.AllowPrincipal(context.Background(), nil, authMeta(), p); !res.Allowed || limiter.Len() != 0 {
		t.Fatalf("auth tier principal = %+v len=%d", res, limiter.Len())
	}
	// 非 /api/v1 页面写不参与阶段二。
	page := apiDefaultMeta()
	page.Path = "/preferences/theme"
	if res := limiter.AllowPrincipal(context.Background(), nil, page, p); !res.Allowed || limiter.Len() != 0 {
		t.Fatalf("page principal = %+v len=%d", res, limiter.Len())
	}
	// 已认证 API 请求按 PrincipalID（会话 ID）计数：60 次后拒绝。
	for i := 0; i < 60; i++ {
		if res := limiter.AllowPrincipal(context.Background(), nil, meta, p); !res.Allowed {
			t.Fatalf("principal request %d = %+v", i+1, res)
		}
	}
	res := limiter.AllowPrincipal(context.Background(), nil, meta, p)
	if res.Allowed || res.RetryAfter != 1 {
		t.Fatalf("61st principal = %+v, want denied retry=1", res)
	}
	if limiter.Len() != 1 {
		t.Fatalf("principal buckets = %d, want 1", limiter.Len())
	}
	// 同一用户不同会话 ID 是不同主体键（按会话 ID 计数）。
	other := p
	other.PrincipalID = "sess-2"
	if res := limiter.AllowPrincipal(context.Background(), nil, meta, other); !res.Allowed {
		t.Fatalf("different session = %+v", res)
	}
	// 同一主体在 tool 档使用独立桶。
	if res := limiter.AllowPrincipal(context.Background(), nil, toolMeta(), p); !res.Allowed {
		t.Fatalf("tool principal = %+v", res)
	}
	if limiter.Len() != 3 {
		t.Fatalf("buckets = %d, want 3", limiter.Len())
	}
}

func TestAllowAuthAccountSessionCredentialTier(t *testing.T) {
	clock := newFakeClock()
	limiter, err := New(Options{Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	meta := httpx.RouteMeta{RateLimit: httpx.MetaRateLimitAuth, Auth: httpx.MetaAuthSession, Path: "/api/v1/profile/password"}
	p := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "user-1", PrincipalID: "session-1"}
	for i := 0; i < 10; i++ {
		if res := limiter.AllowAuthAccount(context.Background(), nil, meta, p); !res.Allowed {
			t.Fatalf("request %d = %+v", i+1, res)
		}
	}
	res := limiter.AllowAuthAccount(context.Background(), nil, meta, p)
	if res.Allowed || res.RetryAfter != 6 {
		t.Fatalf("11th account request = %+v, want denied retry=6", res)
	}
	// 非 auth/session 路由不计数。
	if res := limiter.AllowAuthAccount(context.Background(), nil, apiDefaultMeta(), p); !res.Allowed {
		t.Fatalf("api default auth-account = %+v", res)
	}
	if res := limiter.AllowAuthAccount(context.Background(), nil, httpx.RouteMeta{RateLimit: httpx.MetaRateLimitAuth, Auth: httpx.MetaAuthPublic}, p); !res.Allowed {
		t.Fatalf("public auth-account = %+v", res)
	}
	if limiter.Len() != 1 {
		t.Fatalf("buckets = %d, want 1", limiter.Len())
	}
}

func TestNormalizeEmail(t *testing.T) {
	valid := map[string]string{
		" User@Example.COM ":    "user@example.com",
		"a+tag@sub.example.com": "a+tag@sub.example.com",
	}
	for raw, want := range valid {
		got, ok := normalizeEmail(raw)
		if !ok || got != want {
			t.Errorf("normalizeEmail(%q) = (%q,%v), want (%q,true)", raw, got, ok, want)
		}
	}
	valid["A@LOCALHOST"] = "a@localhost"
	invalid := []string{
		"", "no-at", "@example.com", "user@", "a@b@c", "user@.example.com",
		"user@example..com", "user@example.com.", ".user@example.com", "user.@example.com",
		"user name@example.com", "user@-example.com", "user@example-.com", "üser@example.com",
		strings.Repeat("a", 65) + "@example.com", "user@" + strings.Repeat("a", 254),
	}
	for _, raw := range invalid {
		if got, ok := normalizeEmail(raw); ok {
			t.Errorf("normalizeEmail(%q) unexpectedly succeeded => %q", raw, got)
		}
	}
}
