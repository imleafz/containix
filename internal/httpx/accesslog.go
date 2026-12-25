package httpx

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"net/http"
	"strings"
	"time"
)

// AccessLogMiddleware 写出脱敏后的结构化访问日志：
//   - 仅记录已注册路由 ID/模板（未匹配为 unmatched），绝不记录原始路径/查询串/头/体；
//   - 仅常规 2xx/3xx 成功访问 INFO 可按 request_id 稳定哈希采样；
//   - 4xx/5xx、降级/安全拒绝、慢请求与 panic 永不采样；
//   - 探针/指标/pprof/静态资源成功不写常规 INFO 日志，失败写 WARN/ERROR。
func AccessLogMiddleware(opts Options) Middleware {
	return accessLog(newMiddlewareEnv(opts))
}

func accessLog(env *middlewareEnv) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := env.now()
			capture := &responseCapture{ResponseWriter: w}
			defer func() {
				// defer 确保 panic 中止连接（ErrAbortHandler）向外传播时仍写访问日志。
				duration := env.now().Sub(start)
				status := capture.Status()
				state := StateFromContext(r.Context())
				requestID := RequestID(r.Context())
				if state.outcomeValue() == "panic" && status < 500 {
					status = http.StatusInternalServerError
				}

				nonRoutine := status >= 400 || state.nonRoutineValue() || state.outcomeValue() == "panic" ||
					state.errorCodeValue() != ""
				slow := duration >= env.opts.SlowRequestThreshold
				quiet := isQuietPath(r.URL.Path) || state.skipAccessLogValue()
				if quiet && status < 400 && !nonRoutine {
					// 探针/指标/pprof/静态资源成功（含慢成功）不写常规访问 INFO 日志。
					return
				}

				outcome := state.outcomeValue()
				if outcome == "" {
					outcome = defaultOutcome(status)
				}
				outcome = SanitizeText(outcome, 64)
				if strings.TrimSpace(outcome) == "" {
					outcome = defaultOutcome(status)
				}
				level := accessLogLevel(status, nonRoutine, slow, state)
				if level == "info" && !sampleAccessLog(env.opts.LogSampleRate, requestID) {
					return
				}

				method := SanitizeText(r.Method, 16)
				routeID := normalizeLogRouteID(state.RouteID())
				routePath := normalizeLogRoutePath(state.RoutePath())
				if routePath == "unmatched" && routeID != "unmatched" {
					routePath = routeID
				}
				clientIP := ""
				if info, ok := ClientInfoFromContext(r.Context()); ok {
					clientIP = info.IPString()
				}
				durationMS := math.Round(float64(duration)/float64(time.Microsecond)) / 1000

				args := make([]any, 0, 30)
				args = append(args,
					"event", "http.request",
					"method", method,
					"route_id", routeID,
					"path", routePath,
					"status", status,
					"bytes", capture.bytes,
					"duration_ms", durationMS,
					"outcome", outcome,
					"user_agent", SanitizeField(r.UserAgent()),
				)
				if clientIP != "" {
					args = append(args, "client_ip", clientIP)
				}
				if code := state.errorCodeValue(); code != "" {
					args = append(args, "error_code", SanitizeText(code, 64))
				}
				if actorType, actorID := state.actorValues(); actorType != "" || actorID != "" {
					if actorType != "" {
						args = append(args, "actor_type", SanitizeText(actorType, 32))
					}
					if actorID != "" {
						args = append(args, "actor_id", SanitizeText(actorID, 128))
					}
				}
				if module := state.moduleValue(); module != "" {
					args = append(args, "module", SanitizeText(module, 64))
				}
				if slow {
					args = append(args, "slow", true)
				}

				log := env.opts.Logger
				if requestID != "" {
					log = log.With("request_id", requestID)
				}
				switch level {
				case "error":
					log.Error("http request completed", args...)
				case "warn":
					log.Warn("http request completed", args...)
				default:
					log.Info("http request completed", args...)
				}
			}()
			next.ServeHTTP(capture, r)
		})
	}
}

func accessLogLevel(status int, nonRoutine, slow bool, state *RequestState) string {
	if status >= 500 || state.outcomeValue() == "panic" {
		return "error"
	}
	if status >= 400 || nonRoutine || slow {
		return "warn"
	}
	return "info"
}

func defaultOutcome(status int) string {
	switch {
	case status >= 500:
		return "error"
	case status >= 400:
		return "client_error"
	case status >= 300:
		return "redirect"
	default:
		return "success"
	}
}

// normalizeLogRouteID 仅允许已注册路由 ID 的安全字符（禁止原始路径/查询串）。
func normalizeLogRouteID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "unmatched"
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' {
			continue
		}
		return "unmatched"
	}
	return value
}

// normalizeLogRoutePath 仅允许路由模板形态（字面段与单段 {param}），不记录原始路径。
func normalizeLogRoutePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "unmatched"
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '/' || c == '{' || c == '}' {
			continue
		}
		return "unmatched"
	}
	return value
}

func isQuietPath(path string) bool {
	return path == "/health" || path == "/ready" || path == "/metrics" ||
		path == "/debug/pprof" || strings.HasPrefix(path, "/debug/pprof/") ||
		path == "/static" || strings.HasPrefix(path, "/static/")
}

func isMetricsExcludedPath(path string) bool {
	return isQuietPath(path)
}

func sampleAccessLog(rate float64, requestID string) bool {
	if rate >= 1 {
		return true
	}
	if rate <= 0 {
		return false
	}
	sum := sha256.Sum256([]byte(requestID))
	v := binary.BigEndian.Uint64(sum[:8]) >> 11
	return float64(v)/float64(uint64(1)<<53) < rate
}
