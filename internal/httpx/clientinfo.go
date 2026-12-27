package httpx

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// ClientInfo 是按可信代理规则解析后的有效连接信息。
type ClientInfo struct {
	PeerIP       net.IP
	ClientIP     net.IP
	Scheme       string // "http" 或 "https"
	Host         string
	TrustedProxy bool
	Forwarded    bool
}

// IPString 返回规范化客户端 IP 字符串（无 IP 时为空）。
func (c ClientInfo) IPString() string {
	if len(c.ClientIP) == 0 {
		return ""
	}
	return c.ClientIP.String()
}

// ForwardedIssue 描述一次被拒绝的转发头（只含固定头标签与原因，不含原始值）。
type ForwardedIssue struct {
	Header string // forwarded / x_forwarded_for / x_forwarded_proto / x_forwarded_host
	Reason string // malformed / empty
}

type clientInfoKey struct{}

// ClientInfoFromContext 返回可信代理中间件解析的结果。
func ClientInfoFromContext(ctx context.Context) (ClientInfo, bool) {
	if ctx == nil {
		return ClientInfo{}, false
	}
	v, ok := ctx.Value(clientInfoKey{}).(ClientInfo)
	return v, ok
}

func contextWithClientInfo(ctx context.Context, info ClientInfo) context.Context {
	return context.WithValue(ctx, clientInfoKey{}, info)
}

// EffectiveScheme 返回当前请求有效 scheme（内置 TLS 或受信代理 proto=https）。
func EffectiveScheme(r *http.Request) string {
	if r == nil {
		return "http"
	}
	if info, ok := ClientInfoFromContext(r.Context()); ok && info.Scheme != "" {
		return info.Scheme
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// EffectiveHost 返回可信代理解析后的有效 Host（无 ClientInfo 时回退直连 Host）。
func EffectiveHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if info, ok := ClientInfoFromContext(r.Context()); ok && info.Host != "" {
		return info.Host
	}
	return r.Host
}

// IsSecureRequest 报告请求是否处于安全传输语义（内置 TLS 或受信代理 proto=https），
// 或属于本地开发回环场景：有效 Host 与直连 RemoteAddr 均为回环地址
// （http://localhost / 127.0.0.1 / [::1]，与浏览器 Secure Cookie 例外一致）。
func IsSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if EffectiveScheme(r) == "https" {
		return true
	}
	return isLoopbackHost(EffectiveHost(r)) && isLoopbackPeer(r.RemoteAddr)
}

func isLoopbackPeer(remoteAddr string) bool {
	ip := parsePeerIP(remoteAddr)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	h := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		h = parsedHost
	} else {
		h = strings.Trim(host, "[]")
	}
	if i := strings.LastIndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ClientInfoMiddleware 解析直连 peer、可信代理转发头，并把结果注入上下文。
// 直连 peer 不在 TRUSTED_PROXIES 时完全忽略 Forwarded/X-Forwarded-*。
func ClientInfoMiddleware(opts Options) Middleware {
	return clientInfo(newMiddlewareEnv(opts))
}

func clientInfo(env *middlewareEnv) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info, issues := ResolveClientInfo(r, env.opts.TrustedProxies)
			if len(issues) > 0 {
				requestID := RequestID(r.Context())
				log := env.opts.Logger
				if requestID != "" {
					log = log.With("request_id", requestID)
				}
				for _, issue := range issues {
					log.Warn("forwarding header rejected; falling back to direct peer/scheme/host",
						"event", "http.forwarded_header_rejected",
						"header", issue.Header,
						"reason", issue.Reason,
					)
					if env.opts.Metrics != nil {
						env.opts.Metrics.ForwardedHeaderRej.Inc(issue.Header)
					}
				}
			}
			ctx := contextWithClientInfo(r.Context(), info)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ResolveClientInfo 实现部署基线 §5.2 的客户端 IP/scheme/host 取值链：
//   - 仅当直连 peer 命中可信代理 CIDR 时才解析转发头；
//   - 单一 Forwarded（RFC 7239，忽略 by）优先于 X-Forwarded-For/Proto/Host；不合并；
//   - 客户端 IP 从右到左跳过可信 CIDR，全部可信时取最左项；
//   - 任一格式错误回退直连 peer/本地 scheme/Host，不推导更可信来源。
func ResolveClientInfo(r *http.Request, trusted []*net.IPNet) (ClientInfo, []ForwardedIssue) {
	info := ClientInfo{Scheme: "http", Host: ""}
	if r == nil {
		return info, nil
	}
	if r.TLS != nil {
		info.Scheme = "https"
	}
	info.Host = r.Host
	info.PeerIP = parsePeerIP(r.RemoteAddr)
	info.ClientIP = info.PeerIP
	if !peerTrusted(info.PeerIP, trusted) {
		return info, nil
	}
	info.TrustedProxy = true

	forwardedVals, hasForwarded := headerValues(r, "Forwarded")
	_, hasXFF := headerValues(r, "X-Forwarded-For")
	_, hasXFP := headerValues(r, "X-Forwarded-Proto")
	_, hasXFH := headerValues(r, "X-Forwarded-Host")
	if !hasForwarded && !hasXFF && !hasXFP && !hasXFH {
		return info, nil
	}
	info.Forwarded = true

	if hasForwarded {
		raw := strings.Join(forwardedVals, ",")
		if strings.TrimSpace(raw) == "" {
			return info, []ForwardedIssue{{Header: "forwarded", Reason: "empty"}}
		}
		fwd, err := parseForwarded(raw)
		if err != nil {
			return info, []ForwardedIssue{{Header: "forwarded", Reason: "malformed"}}
		}
		if len(fwd.forValues) > 0 {
			if ip := selectClientIP(fwd.forValues, trusted); ip != nil {
				info.ClientIP = ip
			}
		}
		if fwd.proto != "" {
			info.Scheme = fwd.proto
		}
		if fwd.host != "" {
			info.Host = fwd.host
		}
		return info, nil
	}

	var issues []ForwardedIssue
	if hasXFF {
		vals, _ := headerValues(r, "X-Forwarded-For")
		raw := strings.Join(vals, ",")
		if strings.TrimSpace(raw) == "" {
			issues = append(issues, ForwardedIssue{Header: "x_forwarded_for", Reason: "empty"})
		} else if ip, ok := parseXFF(raw, trusted); ok {
			info.ClientIP = ip
		} else {
			issues = append(issues, ForwardedIssue{Header: "x_forwarded_for", Reason: "malformed"})
		}
	}
	if hasXFP {
		vals, _ := headerValues(r, "X-Forwarded-Proto")
		if len(vals) != 1 {
			issues = append(issues, ForwardedIssue{Header: "x_forwarded_proto", Reason: "malformed"})
		} else if proto, ok := parseForwardedProto(vals[0]); ok {
			info.Scheme = proto
		} else {
			issues = append(issues, ForwardedIssue{Header: "x_forwarded_proto", Reason: "malformed"})
		}
	}
	if hasXFH {
		vals, _ := headerValues(r, "X-Forwarded-Host")
		if len(vals) != 1 {
			issues = append(issues, ForwardedIssue{Header: "x_forwarded_host", Reason: "malformed"})
		} else if host, ok := parseForwardedHost(vals[0]); ok {
			info.Host = host
		} else {
			issues = append(issues, ForwardedIssue{Header: "x_forwarded_host", Reason: "malformed"})
		}
	}
	return info, issues
}

// headerValues 返回头值并报告该头是否存在（含空值/空多行）。
func headerValues(r *http.Request, name string) ([]string, bool) {
	vals, ok := r.Header[http.CanonicalHeaderKey(name)]
	if !ok {
		// 测试可能直接写非规范化 map key。
		for k, v := range r.Header {
			if strings.EqualFold(k, name) {
				return v, true
			}
		}
		return nil, false
	}
	return vals, true
}

func parsePeerIP(remoteAddr string) net.IP {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return nil
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return normalizeIP(host)
	}
	return normalizeIP(strings.Trim(remoteAddr, "[]"))
}

func normalizeIP(s string) net.IP {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "% \t\r\n") {
		return nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...)
	}
	return append(net.IP(nil), ip.To16()...)
}

func peerTrusted(ip net.IP, trusted []*net.IPNet) bool {
	if ip == nil || len(trusted) == 0 {
		return false
	}
	for _, network := range trusted {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func selectClientIP(chain []net.IP, trusted []*net.IPNet) net.IP {
	if len(chain) == 0 {
		return nil
	}
	for i := len(chain) - 1; i >= 0; i-- {
		ip := chain[i]
		if ip == nil {
			continue
		}
		if !peerTrusted(ip, trusted) {
			return ip
		}
	}
	return chain[0]
}

type forwardedHeader struct {
	forValues []net.IP
	proto     string
	host      string
}

// parseForwarded 严格解析 RFC 7239 Forwarded 列表，拒绝 obfuscated/unknown/非法值。
func parseForwarded(raw string) (forwardedHeader, error) {
	var out forwardedHeader
	elements, err := splitQuoted(raw, ',')
	if err != nil {
		return out, err
	}
	sawElement := false
	for _, elem := range elements {
		elem = strings.TrimSpace(elem)
		if elem == "" {
			return out, errMalformedForwarded
		}
		sawElement = true
		pairs, err := splitQuoted(elem, ';')
		if err != nil {
			return out, errMalformedForwarded
		}
		for _, pair := range pairs {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				return out, errMalformedForwarded
			}
			key, rawVal, ok := strings.Cut(pair, "=")
			if !ok {
				return out, errMalformedForwarded
			}
			key = strings.ToLower(strings.TrimSpace(key))
			if key == "" {
				return out, errMalformedForwarded
			}
			val, _, err := unquoteForwardedValue(strings.TrimSpace(rawVal))
			if err != nil || val != strings.TrimSpace(val) {
				return out, errMalformedForwarded
			}
			switch key {
			case "for":
				ip, err := parseForwardedIP(val)
				if err != nil {
					return out, errMalformedForwarded
				}
				out.forValues = append(out.forValues, ip)
			case "proto":
				proto, ok := parseForwardedProto(val)
				if !ok {
					return out, errMalformedForwarded
				}
				out.proto = proto
			case "host":
				host, ok := parseForwardedHost(val)
				if !ok {
					return out, errMalformedForwarded
				}
				out.host = host
			case "by":
				// 忽略 by
			default:
				// RFC 7239 允许扩展参数；未知参数不信任也不影响取值。
			}
		}
	}
	if !sawElement {
		return out, errMalformedForwarded
	}
	return out, nil
}

type forwardedError string

func (e forwardedError) Error() string { return string(e) }

const errMalformedForwarded forwardedError = "malformed forwarded header"

// splitQuoted 按分隔符切分 RFC 7239 片段，支持 quoted-string 与反斜杠转义。
func splitQuoted(s string, sep byte) ([]string, error) {
	var parts []string
	start := 0
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && c == sep {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if inQuotes || escaped {
		return nil, errMalformedForwarded
	}
	parts = append(parts, s[start:])
	return parts, nil
}

func unquoteForwardedValue(v string) (string, bool, error) {
	if v == "" {
		return "", false, errMalformedForwarded
	}
	if v[0] != '"' {
		if strings.ContainsAny(v, "\"\\ \t\r\n") {
			return "", false, errMalformedForwarded
		}
		return v, false, nil
	}
	if len(v) < 2 || v[len(v)-1] != '"' {
		return "", false, errMalformedForwarded
	}
	var b strings.Builder
	escaped := false
	for i := 1; i < len(v)-1; i++ {
		c := v[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return "", false, errMalformedForwarded
		}
		b.WriteByte(c)
	}
	if escaped {
		return "", false, errMalformedForwarded
	}
	return b.String(), true, nil
}

func parseForwardedIP(v string) (net.IP, error) {
	if v == "" || v != strings.TrimSpace(v) || strings.ContainsAny(v, " \t\r\n\u0000") || strings.HasPrefix(v, "_") ||
		strings.EqualFold(v, "unknown") || strings.Contains(v, "%") {
		return nil, errMalformedForwarded
	}
	if strings.HasPrefix(v, "[") {
		end := strings.IndexByte(v, ']')
		if end < 0 {
			return nil, errMalformedForwarded
		}
		host := v[1:end]
		rest := v[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !validPort(rest[1:]) {
				return nil, errMalformedForwarded
			}
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() != nil {
			return nil, errMalformedForwarded
		}
		return normalizeIP(host), nil
	}
	// IPv4 或 IPv4:port。
	if strings.Count(v, ":") == 1 {
		host, port, _ := strings.Cut(v, ":")
		if !validPort(port) {
			return nil, errMalformedForwarded
		}
		ip := normalizeIP(host)
		if ip == nil || ip.To4() == nil {
			return nil, errMalformedForwarded
		}
		return ip, nil
	}
	if strings.Contains(v, ":") && strings.Count(v, ":") > 1 {
		// IPv6 字面量（允许无方括号，但不允许端口歧义）。
		ip := normalizeIP(v)
		if ip == nil || ip.To4() != nil {
			return nil, errMalformedForwarded
		}
		return ip, nil
	}
	ip := normalizeIP(v)
	if ip == nil {
		return nil, errMalformedForwarded
	}
	return ip, nil
}

func parseForwardedProto(v string) (string, bool) {
	v = strings.TrimSpace(strings.ToLower(v))
	if v != "http" && v != "https" {
		return "", false
	}
	return v, true
}

func parseForwardedHost(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, " \t\r\n\u0000/\\@?#%\"") {
		return "", false
	}
	if strings.HasPrefix(v, "[") {
		end := strings.IndexByte(v, ']')
		if end < 0 {
			return "", false
		}
		host := v[1:end]
		rest := v[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !validPort(rest[1:]) {
				return "", false
			}
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return "", false
		}
		return strings.ToLower(v), true
	}
	host := v
	if strings.Count(v, ":") == 1 {
		h, port, _ := strings.Cut(v, ":")
		if h == "" || !validPort(port) {
			return "", false
		}
		host = h
	} else if strings.Count(v, ":") > 1 {
		return "", false
	}
	if host == "" || len(host) > 253 {
		return "", false
	}
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '.' {
			continue
		}
		return "", false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.HasPrefix(host, "-") ||
		strings.HasSuffix(host, "-") {
		return "", false
	}
	return strings.ToLower(v), true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	p, err := strconv.Atoi(port)
	return err == nil && p >= 1 && p <= 65535
}

func parseXFF(raw string, trusted []*net.IPNet) (net.IP, bool) {
	parts := strings.Split(raw, ",")
	chain := make([]net.IP, 0, len(parts))
	for _, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" || strings.ContainsAny(entry, " \t\r\n\v\f\x00") {
			return nil, false
		}
		ip, ok := parseXFFEntry(entry)
		if !ok {
			return nil, false
		}
		chain = append(chain, ip)
	}
	if len(chain) == 0 {
		return nil, false
	}
	return selectClientIP(chain, trusted), true
}

func parseXFFEntry(entry string) (net.IP, bool) {
	if strings.HasPrefix(entry, "[") {
		end := strings.IndexByte(entry, ']')
		if end < 0 {
			return nil, false
		}
		host := entry[1:end]
		rest := entry[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !validPort(rest[1:]) {
				return nil, false
			}
		}
		ip := normalizeIP(host)
		if ip == nil || ip.To4() != nil {
			return nil, false
		}
		return ip, true
	}
	if strings.Count(entry, ":") == 1 {
		host, port, _ := strings.Cut(entry, ":")
		if !validPort(port) {
			return nil, false
		}
		ip := normalizeIP(host)
		if ip == nil || ip.To4() == nil {
			return nil, false
		}
		return ip, true
	}
	ip := normalizeIP(entry)
	if ip == nil {
		return nil, false
	}
	return ip, true
}
