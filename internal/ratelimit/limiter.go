package ratelimit

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
)

// Tier 是限流档位（与 containix_rate_limit_rejected_total 的固定 tier 标签一致）。
type Tier string

const (
	TierAuthIP      Tier = "auth_ip"
	TierAuthAccount Tier = "auth_account"
	TierAPIDefault  Tier = "api_default"
	TierTool        Tier = "tool"
)

// 默认档位数值（安全基线第 9 节 / ADR 0012 保持的默认值）。
const (
	DefaultAuthIPPerMinute      = 20
	DefaultAuthIPBurst          = 20
	DefaultAuthAccountPerMinute = 10
	DefaultAuthAccountBurst     = 10
	DefaultAPIDefaultPerMinute  = 300
	DefaultAPIDefaultBurst      = 60
	DefaultToolPerMinute        = 10
	DefaultToolBurst            = 10
)

// 内存边界：桶空闲 10 分钟过期，单副本最多 10 万个桶（ADR 0012）。
const (
	DefaultIdleTTL    = 10 * time.Minute
	DefaultMaxBuckets = 100_000
	maxBucketsLimit   = 1_000_000
	maxPerMinute      = 1_000_000
	maxBurst          = 1_000_000
)

// tokenScale 是 1 枚令牌的整数刻度（60e9）：每分钟补充 perMinute 枚令牌，
// 即每纳秒补充 perMinute 个单位（elapsedNs * perMinute），避免浮点误差影响
// Retry-After 的向上取整边界。
const unitsPerToken int64 = 60_000_000_000

// ErrInvalidConfig、ErrInvalidTier、ErrInvalidClock、ErrMissingPrincipal 与
// ErrUnavailable 都是限流器内部错误；实现按规格 fail-open，将错误放入
// httpx.RateLimitResult.Err 交给网关记录告警并继续认证/授权。
var (
	ErrInvalidConfig    = errors.New("ratelimit: invalid configuration")
	ErrInvalidTier      = errors.New("ratelimit: invalid tier")
	ErrInvalidClock     = errors.New("ratelimit: invalid clock")
	ErrMissingPrincipal = errors.New("ratelimit: missing principal")
	ErrUnavailable      = errors.New("ratelimit: limiter unavailable")
)

// TierLimit 是单个档位的限流参数（每分钟令牌数与突发容量）。
type TierLimit struct {
	PerMinute int
	Burst     int
}

// Limits 汇总四个固定档位。
type Limits struct {
	AuthIP      TierLimit
	AuthAccount TierLimit
	APIDefault  TierLimit
	Tool        TierLimit
}

// DefaultLimits 返回安全基线第 9 节固定的默认档位。
func DefaultLimits() Limits {
	return Limits{
		AuthIP:      TierLimit{PerMinute: DefaultAuthIPPerMinute, Burst: DefaultAuthIPBurst},
		AuthAccount: TierLimit{PerMinute: DefaultAuthAccountPerMinute, Burst: DefaultAuthAccountBurst},
		APIDefault:  TierLimit{PerMinute: DefaultAPIDefaultPerMinute, Burst: DefaultAPIDefaultBurst},
		Tool:        TierLimit{PerMinute: DefaultToolPerMinute, Burst: DefaultToolBurst},
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.AuthIP == (TierLimit{}) {
		l.AuthIP = d.AuthIP
	}
	if l.AuthAccount == (TierLimit{}) {
		l.AuthAccount = d.AuthAccount
	}
	if l.APIDefault == (TierLimit{}) {
		l.APIDefault = d.APIDefault
	}
	if l.Tool == (TierLimit{}) {
		l.Tool = d.Tool
	}
	return l
}

func validateLimit(limit TierLimit) error {
	if limit.PerMinute <= 0 || limit.PerMinute > maxPerMinute {
		return ErrInvalidConfig
	}
	if limit.Burst <= 0 || limit.Burst > maxBurst {
		return ErrInvalidConfig
	}
	return nil
}

// Options 配置 Limiter；零值使用默认档位、10 分钟空闲过期与 10 万桶上限。
type Options struct {
	Limits     Limits
	Now        func() time.Time
	Metrics    *metrics.Baseline
	MaxBuckets int
	IdleTTL    time.Duration
}

type bucket struct {
	key            string
	tokens         int64
	lastRefillNano int64
	lastUsedNano   int64
}

// Limiter 是按副本本地内存的令牌桶限流器，并发安全。
type Limiter struct {
	limits     map[Tier]TierLimit
	now        func() time.Time
	metrics    *metrics.Baseline
	maxBuckets int
	idleTTL    time.Duration

	mu      sync.Mutex
	buckets map[string]*list.Element
	lru     *list.List
}

// New 校验配置并构造限流器；非法配置返回 ErrInvalidConfig（组合根启动 fail-closed）。
func New(opts Options) (*Limiter, error) {
	limits := opts.Limits.withDefaults()
	for _, limit := range []TierLimit{limits.AuthIP, limits.AuthAccount, limits.APIDefault, limits.Tool} {
		if err := validateLimit(limit); err != nil {
			return nil, err
		}
	}
	maxBuckets := opts.MaxBuckets
	if maxBuckets == 0 {
		maxBuckets = DefaultMaxBuckets
	}
	if maxBuckets < 0 || maxBuckets > maxBucketsLimit {
		return nil, ErrInvalidConfig
	}
	idleTTL := opts.IdleTTL
	if idleTTL == 0 {
		idleTTL = DefaultIdleTTL
	}
	if idleTTL < 0 {
		return nil, ErrInvalidConfig
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		limits: map[Tier]TierLimit{
			TierAuthIP:      limits.AuthIP,
			TierAuthAccount: limits.AuthAccount,
			TierAPIDefault:  limits.APIDefault,
			TierTool:        limits.Tool,
		},
		now:        now,
		metrics:    opts.Metrics,
		maxBuckets: maxBuckets,
		idleTTL:    idleTTL,
		buckets:    make(map[string]*list.Element),
		lru:        list.New(),
	}, nil
}

// AllowPreAuth 执行阶段一预认证限流：
//   - auth 档：先按客户端 IP 检查认证 IP 档，公开认证端点再有界提取账号标识
//     并检查账号档（畸形/非 UTF-8/超长/缺省不建账号桶但仍消耗 IP 桶）；
//   - api_default / tool 档：按客户端 IP 兜底；
//   - exempt 直接放行（网关也会跳过）。
func (l *Limiter) AllowPreAuth(_ context.Context, r *http.Request, meta httpx.RouteMeta, info httpx.ClientInfo) httpx.RateLimitResult {
	if meta.RateLimit == httpx.MetaRateLimitExempt {
		return httpx.RateLimitResult{Allowed: true}
	}
	if l == nil {
		return httpx.RateLimitResult{Allowed: true, Err: ErrUnavailable}
	}
	switch meta.RateLimit {
	case httpx.MetaRateLimitAuth:
		ipKey := ipBucketKey(TierAuthIP, info, r)
		if res := l.consume(TierAuthIP, ipKey); !res.Allowed || res.Err != nil {
			return res
		}
		if meta.Auth == httpx.MetaAuthPublic {
			if accountKey, ok := authAccountKeyFromRequest(r); ok {
				if res := l.consume(TierAuthAccount, accountKey); !res.Allowed || res.Err != nil {
					return res
				}
			}
		}
		return httpx.RateLimitResult{Allowed: true}
	case httpx.MetaRateLimitAPIDefault:
		return l.consume(TierAPIDefault, ipBucketKey(TierAPIDefault, info, r))
	case httpx.MetaRateLimitTool:
		return l.consume(TierTool, ipBucketKey(TierTool, info, r))
	default:
		return l.failOpen(ErrInvalidTier)
	}
}

// AllowPrincipal 执行阶段二主体限流：仅 /api/v1 的 api_default/tool 路由按认证
// 主体（会话 ID / API Key ID 的哈希）计数；认证/凭据档与页面/片段只走阶段一。
func (l *Limiter) AllowPrincipal(_ context.Context, _ *http.Request, meta httpx.RouteMeta, principal httpx.Principal) httpx.RateLimitResult {
	if meta.RateLimit != httpx.MetaRateLimitAPIDefault && meta.RateLimit != httpx.MetaRateLimitTool {
		return httpx.RateLimitResult{Allowed: true}
	}
	if !strings.HasPrefix(meta.Path, "/api/v1/") {
		return httpx.RateLimitResult{Allowed: true}
	}
	if !principal.Authenticated() {
		return httpx.RateLimitResult{Allowed: true}
	}
	if l == nil {
		return httpx.RateLimitResult{Allowed: true, Err: ErrUnavailable}
	}
	principalID := principal.PrincipalID
	if principalID == "" {
		principalID = principal.ActorID
	}
	if principalID == "" {
		return l.failOpen(ErrMissingPrincipal)
	}
	tier := TierAPIDefault
	if meta.RateLimit == httpx.MetaRateLimitTool {
		tier = TierTool
	}
	return l.consume(tier, principalBucketKey(tier, principalID))
}

// AllowAuthAccount 是 httpx.AuthAccountRateLimiter 的可选扩展：会话认证成功后、
// 口令/TOTP 校验前对 auth 档的会话凭据端点补查账号档（键为会话用户 ID 的哈希），
// 仍属阶段一，不叠加 API 默认档。
func (l *Limiter) AllowAuthAccount(_ context.Context, _ *http.Request, meta httpx.RouteMeta, principal httpx.Principal) httpx.RateLimitResult {
	if meta.RateLimit != httpx.MetaRateLimitAuth || meta.Auth != httpx.MetaAuthSession || !principal.Authenticated() {
		return httpx.RateLimitResult{Allowed: true}
	}
	if l == nil {
		return httpx.RateLimitResult{Allowed: true, Err: ErrUnavailable}
	}
	userID := principal.ActorID
	if userID == "" {
		userID = principal.PrincipalID
	}
	if userID == "" {
		return l.failOpen(ErrMissingPrincipal)
	}
	return l.consume(TierAuthAccount, accountBucketKey("user", userID))
}

// Len 返回当前桶数量（测试与诊断使用）。
func (l *Limiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) failOpen(err error) httpx.RateLimitResult {
	l.recordError()
	return httpx.RateLimitResult{Allowed: true, Err: err}
}

func (l *Limiter) recordError() {
	if l != nil && l.metrics != nil && l.metrics.RateLimitErrors != nil {
		l.metrics.RateLimitErrors.Inc()
	}
}

func (l *Limiter) consume(tier Tier, key string) httpx.RateLimitResult {
	if l == nil {
		return httpx.RateLimitResult{Allowed: true, Err: ErrUnavailable}
	}
	limit, ok := l.limits[tier]
	if !ok {
		return l.failOpen(ErrInvalidTier)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	nowNano := now.UnixNano()
	if nowNano < 0 {
		l.recordError()
		return httpx.RateLimitResult{Allowed: true, Err: ErrInvalidClock}
	}

	// 过期桶清理：LRU 链表按最近使用时间升序，从尾部移除所有空闲超过 TTL 的桶。
	removed := false
	for back := l.lru.Back(); back != nil; {
		b := back.Value.(*bucket)
		if nowNano >= b.lastUsedNano && nowNano-b.lastUsedNano >= l.idleTTL.Nanoseconds() {
			prev := back.Prev()
			l.removeLocked(back)
			removed = true
			back = prev
			continue
		}
		break
	}

	if elem, exists := l.buckets[key]; exists {
		b := elem.Value.(*bucket)
		l.lru.MoveToFront(elem)
		l.refillLocked(b, limit, nowNano)
		b.lastUsedNano = nowNano
		if removed {
			l.updateBucketsGaugeLocked()
		}
		if b.tokens >= unitsPerToken {
			b.tokens -= unitsPerToken
			return httpx.RateLimitResult{Allowed: true}
		}
		retryAfter := retryAfterSeconds(unitsPerToken-b.tokens, limit.PerMinute)
		l.recordRejected(tier)
		return httpx.RateLimitResult{Allowed: false, RetryAfter: retryAfter}
	}

	// 新桶：超过上限时按 LRU 淘汰最久未使用的桶并记低基数指标。
	for len(l.buckets) >= l.maxBuckets {
		back := l.lru.Back()
		if back == nil {
			break
		}
		l.removeLocked(back)
		if l.metrics != nil && l.metrics.RateLimitEvictions != nil {
			l.metrics.RateLimitEvictions.Inc()
		}
	}

	capacity := int64(limit.Burst) * unitsPerToken
	b := &bucket{
		key:            key,
		tokens:         capacity - unitsPerToken,
		lastRefillNano: nowNano,
		lastUsedNano:   nowNano,
	}
	l.buckets[key] = l.lru.PushFront(b)
	l.updateBucketsGaugeLocked()
	return httpx.RateLimitResult{Allowed: true}
}

// removeLocked 从 map 与 LRU 移除元素；调用方负责更新桶数指标。
func (l *Limiter) removeLocked(elem *list.Element) {
	if elem == nil {
		return
	}
	b, ok := elem.Value.(*bucket)
	if !ok || b == nil {
		l.lru.Remove(elem)
		return
	}
	delete(l.buckets, b.key)
	l.lru.Remove(elem)
}

func (l *Limiter) updateBucketsGaugeLocked() {
	if l.metrics != nil && l.metrics.RateLimitBuckets != nil {
		l.metrics.RateLimitBuckets.Set(float64(len(l.buckets)))
	}
}

func (l *Limiter) refillLocked(b *bucket, limit TierLimit, nowNano int64) {
	if nowNano <= b.lastRefillNano {
		return
	}
	elapsed := nowNano - b.lastRefillNano
	capacity := int64(limit.Burst) * unitsPerToken
	if b.tokens < capacity {
		deficit := capacity - b.tokens
		perMinute := int64(limit.PerMinute)
		// 限制 elapsed 到恰好补满所需纳秒，避免乘法溢出并保持整数精确补充。
		needed := deficit/perMinute + 1
		if elapsed > needed {
			elapsed = needed
		}
		add := elapsed * perMinute
		if add >= deficit {
			b.tokens = capacity
		} else {
			b.tokens += add
		}
	}
	b.lastRefillNano = nowNano
}

func (l *Limiter) recordRejected(tier Tier) {
	if l.metrics != nil && l.metrics.RateLimitRejected != nil {
		l.metrics.RateLimitRejected.Inc(string(tier))
	}
}

// retryAfterSeconds 返回获取 1 枚令牌所需等待的整数秒（向上取整，至少 1）。
// tokens 以 unitsPerToken=60e9 为单位，速率 perMinute 令牌/分钟 => 每纳秒补充
// perMinute 个单位，因此等待秒数 = ceil(deficit / (perMinute * 1e9))。
func retryAfterSeconds(deficit int64, perMinute int) int {
	if deficit <= 0 {
		return 1
	}
	if perMinute <= 0 {
		return 1
	}
	denom := int64(perMinute) * int64(time.Second)
	secs := (deficit + denom - 1) / denom
	if secs < 1 {
		secs = 1
	}
	return int(secs)
}

func clientIPString(info httpx.ClientInfo, r *http.Request) string {
	ip := info.ClientIP
	if len(ip) == 0 && r != nil {
		// 仅作为没有 ClientInfo 中间件时的直连 peer 兜底；绝不读取转发头。
		remote := strings.TrimSpace(r.RemoteAddr)
		if host, _, err := net.SplitHostPort(remote); err == nil {
			ip = net.ParseIP(host)
		} else {
			ip = net.ParseIP(strings.Trim(remote, "[]"))
		}
	}
	if len(ip) == 0 {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if v6 := ip.To16(); v6 != nil {
		return v6.String()
	}
	return "unknown"
}

func ipBucketKey(tier Tier, info httpx.ClientInfo, r *http.Request) string {
	return string(tier) + "|ip|" + clientIPString(info, r)
}

func hashIdentity(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

func accountBucketKey(kind, value string) string {
	return string(TierAuthAccount) + "|" + kind + "|" + hashIdentity(kind, value)
}

func principalBucketKey(tier Tier, principalID string) string {
	return string(tier) + "|principal|" + hashIdentity("principal", principalID)
}
