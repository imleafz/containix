// Package fakek8s 提供最小但线级兼容的假 Kubernetes API server 测试夹具。
//
// 覆盖（纯 Go 标准库、CGO=0、无 client-go 依赖）：
//   - discovery/version/OpenAPI 端点（/version、/api、/api/v1、/apis、
//     /apis/{group}/{version}、/openapi/v2、/openapi/v3、/healthz、/livez、/readyz）；
//   - namespaces、pods、services、configmaps、secrets 等 core v1 资源与
//     deployments/statefulsets/daemonsets/replicasets（apps/v1）、jobs/cronjobs
//     （batch/v1）、ingresses（networking.k8s.io/v1）、RBAC 四类对象的通用
//     CRUD/list/watch/patch（JSON merge、strategic-merge 近似为 merge、JSON patch）、
//     status 与 scale 子资源、dryRun=All、resourceVersion 乐观并发 409、
//     labelSelector/fieldSelector 与 404/409/403/422 标准 Status 错误体；
//   - pod logs（tailLines/follow/timestamps/previous/container 选择、
//     SetPodLog/AppendPodLog/SetPodPreviousLog 可控内容与断线清理）；
//   - pod exec 的最小 WebSocket 升级（v4/v5.channel.k8s.io 子协议、1 字节通道前缀、
//     stdin→stdout 回显、ping/pong/close；不支持 SPDY、resize 生效与真实进程）；
//   - watch 流式事件（BOOKMARK/timeoutSeconds、resourceVersion 回放、watchers
//     断线模拟 DisconnectWatches）、请求审计、故障注入（fail next/delay/drop）、
//     可注入 token 鉴权与自定义路由扩展点；
//   - kubeconfig 生成 helper（指向假 server，支持 bearer token / CA / insecure）。
//
// 本包不实现准入校验、默认值填充、垃圾回收、调度、Pod 状态机、真实容器执行或
// SPDY remotecommand；下游 #107/#108/#109/#110/#111/#112/#113/#114/#118/#120 按需
// 通过 API 种子对象、Handle 扩展自定义响应或补充字段断言。所有状态仅存内存，
// Close 关闭活跃 watch 与 hijack 连接。
package fakek8s

import (
	"net/http"
	"time"
)

// LogLine 是 pod 容器的一条合成日志行。
type LogLine struct {
	Text string
	At   time.Time
}

// WatchEvent 是 /watch 输出的一条线级事件。
type WatchEvent struct {
	Type   string         `json:"type"`
	Object map[string]any `json:"object"`
}

// RequestRecord 是请求审计记录。
type RequestRecord struct {
	Time          time.Time
	Method        string
	Path          string
	RawQuery      string
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
}

// Fault 是可注入的故障/响应覆盖。
type Fault struct {
	Method      string
	PathPrefix  string
	Match       func(*http.Request) bool
	Status      int
	Body        string // 原始响应体；为空且 Status 非 0 时写标准 Status JSON
	Reason      string // Status JSON reason（Body 为空时使用）
	Message     string // Status JSON message（Body 为空时使用）
	ContentType string
	Headers     map[string]string
	Delay       time.Duration
	Drop        bool
	Times       int // 0 视为 1，负数无限
}

type faultState struct {
	fault     Fault
	remaining int
	gone      bool
}

type customRoute struct {
	method  string
	prefix  string
	handler http.Handler
}
