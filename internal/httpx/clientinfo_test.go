package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolveClientInfoUntrustedIgnoresForwardingHeaders(t *testing.T) {
	trusted := mustCIDR(t, "10.0.0.0/8")
	req := httptest.NewRequest(http.MethodGet, "http://direct.example/path", nil)
	req.RemoteAddr = "203.0.113.10:4321"
	req.Header.Set("Forwarded", "for=198.51.100.1;proto=https;host=evil.example")
	req.Header.Set("X-Forwarded-For", "198.51.100.2")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("X-Real-IP", "198.51.100.3")
	info, issues := ResolveClientInfo(req, trusted)
	if len(issues) != 0 {
		t.Fatalf("untrusted forwarding headers must be ignored without issues, got %v", issues)
	}
	if info.TrustedProxy || info.Forwarded {
		t.Fatalf("untrusted peer must not be marked trusted/forwarded: %+v", info)
	}
	if info.IPString() != "203.0.113.10" || info.PeerIP.String() != "203.0.113.10" {
		t.Fatalf("client ip = %q peer = %q", info.IPString(), info.PeerIP)
	}
	if info.Scheme != "http" || info.Host != "direct.example" {
		t.Fatalf("scheme/host = %q/%q", info.Scheme, info.Host)
	}
}

func TestResolveClientInfoForwardedAndXFFPriority(t *testing.T) {
	trusted := mustCIDR(t, "10.0.0.0/8", "2001:db8::/32", "192.168.0.0/16")
	cases := []struct {
		name       string
		peer       string
		headers    map[string][]string
		wantIP     string
		wantScheme string
		wantHost   string
		wantIssues int
	}{
		{
			name: "Forwarded wins over X-Forwarded",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded":         {`for=203.0.113.9, for="[2001:db8::1]:4711";proto=http`},
				"X-Forwarded-For":   {"198.51.100.1"},
				"X-Forwarded-Proto": {"https"},
				"X-Forwarded-Host":  {"evil.example"},
				"X-Real-IP":         {"198.51.100.9"},
				"X-Forwarded-Port":  {"1234"},
			},
			wantIP:     "203.0.113.9",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
		{
			name: "Forwarded rightmost untrusted with skip trusted chain",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for=198.51.100.1, for=203.0.113.7, for=10.0.0.8, for=192.168.1.2`},
			},
			wantIP:     "203.0.113.7",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
		{
			name: "Forwarded all trusted takes leftmost and rightmost proto/host",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for=10.0.0.1;proto=http;host=first.example, for=10.0.0.2;proto=https;host="app.example.com:8443"`},
			},
			wantIP:     "10.0.0.1",
			wantScheme: "https",
			wantHost:   "app.example.com:8443",
		},
		{
			name: "Forwarded quoted IPv6 with port",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for="[2001:4860:4860::8888]:443";proto=https`},
			},
			wantIP:     "2001:4860:4860::8888",
			wantScheme: "https",
			wantHost:   "direct.example",
		},
		{
			name: "Forwarded IPv4 with port",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {"for=198.51.100.20:5555;proto=https;host=app.example.com"},
			},
			wantIP:     "198.51.100.20",
			wantScheme: "https",
			wantHost:   "app.example.com",
		},
		{
			name: "Forwarded missing for/proto falls back per field",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {"host=app.example.com"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "app.example.com",
		},
		{
			name: "XFF right-to-left skips trusted CIDR",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For":   {"203.0.113.50, 10.0.0.2, 10.0.0.3"},
				"X-Forwarded-Proto": {"https"},
				"X-Forwarded-Host":  {"app.example.com:443"},
			},
			wantIP:     "203.0.113.50",
			wantScheme: "https",
			wantHost:   "app.example.com:443",
		},
		{
			name: "XFF all trusted takes leftmost",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"10.0.0.1, 10.0.0.2, 192.168.3.4"},
			},
			wantIP:     "10.0.0.1",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
		{
			name: "XFF IPv4 and bracket IPv6 ports stripped",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.7:8080, [2001:4860:4860::9]:443"},
			},
			wantIP:     "2001:4860:4860::9",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
		{
			name: "XFF single IPv4 with port",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.8:9000"},
			},
			wantIP:     "198.51.100.8",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
		{
			name: "XFF multiple header lines combined",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.30", "10.0.0.4"},
			},
			wantIP:     "198.51.100.30",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
		{
			name: "X-Real-IP and X-Forwarded-Port ignored",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Real-IP":        {"198.51.100.99"},
				"X-Forwarded-Port": {"9999"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
		{
			name: "malformed Forwarded rejects all fields including XFF",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded":         {`for=unknown;proto=https`},
				"X-Forwarded-For":   {"198.51.100.1"},
				"X-Forwarded-Proto": {"https"},
				"X-Forwarded-Host":  {"evil.example"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed Forwarded proto falls back",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for=203.0.113.9;proto=ftp`},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed Forwarded unclosed quote",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for="203.0.113.9`},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed Forwarded host",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {"for=203.0.113.9;host=bad/host"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "empty Forwarded header",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {""},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed XFF empty item",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.1, , 10.0.0.1"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed XFF hostname",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"client.example.com"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed XFF unknown",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"unknown"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed XFF port overflow",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.1:99999"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed XFF control char",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.1\r\nX-Evil: 1"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed XFP list falls back but XFF still used",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For":   {"203.0.113.11"},
				"X-Forwarded-Proto": {"https,http"},
			},
			wantIP:     "203.0.113.11",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "multiple XFP headers rejected",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-Proto": {"https", "http"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "malformed XFH falls back to Host",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-Host": {"evil.example/path"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "XFP case-insensitive and trimmed",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-Proto": {"  HTTPS "},
				"X-Forwarded-Host":  {"APP.EXAMPLE.COM"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "https",
			wantHost:   "app.example.com",
		},
		{
			name: "XFF internal space before port rejected",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.7 :80"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "XFF internal space before IPv6 port rejected",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"[2001:4860:4860::9] :443"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "XFF internal tab rejected",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-For": {"198.51.100.7\t:80"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "Forwarded quoted leading space rejected",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for=" 203.0.113.9"`},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "Forwarded internal space before port rejected",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for="203.0.113.9 :80"`},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "Forwarded quoted trailing space proto rejected",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"Forwarded": {`for=203.0.113.9;proto="https "`},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
			wantIssues: 1,
		},
		{
			name: "XFP http falls back to local TLS scheme? no: trusted header wins http",
			peer: "10.0.0.5:1234",
			headers: map[string][]string{
				"X-Forwarded-Proto": {"http"},
			},
			wantIP:     "10.0.0.5",
			wantScheme: "http",
			wantHost:   "direct.example",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://direct.example/path", nil)
			req.RemoteAddr = tc.peer
			for name, values := range tc.headers {
				for _, v := range values {
					req.Header.Add(name, v)
				}
			}
			info, issues := ResolveClientInfo(req, trusted)
			if len(issues) != tc.wantIssues {
				t.Fatalf("issues = %v, want %d", issues, tc.wantIssues)
			}
			if info.IPString() != tc.wantIP {
				t.Fatalf("client ip = %q, want %q", info.IPString(), tc.wantIP)
			}
			if info.Scheme != tc.wantScheme {
				t.Fatalf("scheme = %q, want %q", info.Scheme, tc.wantScheme)
			}
			if info.Host != tc.wantHost {
				t.Fatalf("host = %q, want %q", info.Host, tc.wantHost)
			}
		})
	}
}

func TestResolveClientInfoTLSOverridesLocalScheme(t *testing.T) {
	trusted := mustCIDR(t, "10.0.0.0/8")
	req := httptest.NewRequest(http.MethodGet, "https://direct.example/", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.TLS = &tlsStatePlaceholder
	info, issues := ResolveClientInfo(req, trusted)
	if len(issues) != 0 || info.Scheme != "https" {
		t.Fatalf("TLS local scheme not used: %+v issues=%v", info, issues)
	}
}

func TestClientInfoMiddlewareLogsRejectedHeaderAndCountsMetric(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	opts := Options{
		Logger:         logger,
		Metrics:        base,
		TrustedProxies: mustCIDR(t, "10.0.0.0/8"),
		LogSampleRate:  0,
	}
	h := New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := ClientInfoFromContext(r.Context())
		if !ok || info.IPString() != "10.0.0.5" || info.Scheme != "http" {
			t.Errorf("unexpected client info in context: %+v ok=%v", info, ok)
		}
		w.WriteHeader(http.StatusOK)
	}))
	req, _ := http.NewRequest(http.MethodGet, "http://direct.example/health", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("Forwarded", `for="secret-token@example.com";proto=https`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := base.ForwardedHeaderRej.Value("forwarded"); got != 1 {
		t.Fatalf("forwarded rejection metric = %v, want 1", got)
	}
	lines := parseJSONLines(t, buf.String())
	entry := findLogEvent(lines, "http.forwarded_header_rejected")
	if entry == nil || entry["header"] != "forwarded" || entry["reason"] != "malformed" || entry["level"] != "WARN" {
		t.Fatalf("unexpected rejection log: %#v", lines)
	}
	if entry["request_id"] == nil || !uuidv7Pattern.MatchString(entry["request_id"].(string)) {
		t.Fatalf("rejection log missing request_id: %#v", entry)
	}
	if strings.Contains(buf.String(), "secret-token") || strings.Contains(buf.String(), "example.com") {
		t.Fatalf("raw forwarding header value leaked to log: %s", buf.String())
	}
}

func TestSecurityHeadersHSTSOnlyForEffectiveHTTPS(t *testing.T) {
	cases := []struct {
		name    string
		peer    string
		headers map[string]string
		tls     bool
		want    bool
	}{
		{"trusted proxy proto https", "10.0.0.5:1234", map[string]string{"X-Forwarded-Proto": "https"}, false, true},
		{"trusted proxy Forwarded https", "10.0.0.5:1234", map[string]string{"Forwarded": "for=203.0.113.9;proto=https"}, false, true},
		{"trusted proxy proto http", "10.0.0.5:1234", map[string]string{"X-Forwarded-Proto": "http"}, false, false},
		{"untrusted proxy proto https ignored", "203.0.113.10:1234", map[string]string{"X-Forwarded-Proto": "https"}, false, false},
		{"trusted proxy malformed proto", "10.0.0.5:1234", map[string]string{"X-Forwarded-Proto": "https,http"}, false, false},
		{"direct built-in TLS", "203.0.113.10:1234", nil, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logger, _ := newTestLogger(t)
			opts := Options{
				Logger:         logger,
				TrustedProxies: mustCIDR(t, "10.0.0.0/8"),
				LogSampleRate:  0,
			}
			h := New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			req, _ := http.NewRequest(http.MethodGet, "http://direct.example/health", nil)
			req.RemoteAddr = tc.peer
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			if tc.tls {
				req.TLS = &tlsStatePlaceholder
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			got := rec.Header().Get("Strict-Transport-Security")
			if tc.want && got != HSTSValue {
				t.Fatalf("HSTS = %q, want %q", got, HSTSValue)
			}
			if !tc.want && got != "" {
				t.Fatalf("unexpected HSTS on http request: %q", got)
			}
		})
	}
}
