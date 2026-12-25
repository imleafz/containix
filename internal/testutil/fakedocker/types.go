// Package fakedocker 提供线级假 Docker Engine API 测试服务器。
//
// 设计目标（#47）：
//   - 纯 Go 标准库、CGO=0，无 Docker SDK 依赖，不接触真实 Docker daemon；
//   - 可作为 http.Handler 注入（httptest 或自定义监听），也提供 TCP/Unix 启动
//     辅助（Unix socket 供 #85 等按 unix:// 连接）；
//   - 实现 /_ping、/version、/info、/events（NDJSON 流）与容器/镜像/网络/卷/
//     exec/attach 的最小可配置 CRUD 与流式行为，返回 Docker 兼容错误 JSON
//     {"message":"..."} 与状态码；
//   - 支持 API 版本前缀协商（/v1.xx/...）、Docker-Experimental/OSType/Api-Version
//     响应头、故障注入（fail next n、延迟、断连、自定义响应/头/体、慢日志分块）、
//     请求审计（方法/路径/版本/头/体）与流式 hijack 回显；
//   - 线程安全；Close 会被测试清理调用，关闭活跃事件订阅、日志跟随等待者与
//     被劫持的连接。
//
// 与真实 daemon 的边界：不执行真实容器/进程，不解析 OCI 镜像层，不实现
// swarm/build/plugins 等完整 API；容器日志与 exec/attach 输出是可控合成数据。
// 下游 #75/#76/#85/#86/#87/#88/#89/#91 等按需扩展或通过 Handle 注册自定义路由。
package fakedocker

import (
	"net/http"
	"time"
)

// LogLine 是容器的一条合成日志。
type LogLine struct {
	// Stream 1=stdout，2=stderr；其他值按 stdout 处理。
	Stream int
	Text   string
	Time   time.Time
}

// Mount 是容器挂载描述。
type Mount struct {
	Type        string `json:"Type,omitempty"`
	Name        string `json:"Name,omitempty"`
	Source      string `json:"Source,omitempty"`
	Destination string `json:"Destination,omitempty"`
	Driver      string `json:"Driver,omitempty"`
	Mode        string `json:"Mode,omitempty"`
	RW          bool   `json:"RW,omitempty"`
}

// Container 是可种子化/由 API 创建的容器描述。
type Container struct {
	ID         string
	Name       string
	Image      string
	ImageID    string
	Command    string
	Cmd        []string
	Env        []string
	Labels     map[string]string
	Tty        bool
	OpenStdin  bool
	Running    bool
	Paused     bool
	ExitCode   int
	CreatedAt  time.Time
	StartedAt  time.Time
	FinishedAt time.Time
	Mounts     []Mount
	Networks   []string
	Logs       []LogLine
	Hostname   string
	User       string
	WorkingDir string
	Entrypoint []string
	HostConfig map[string]any
	// LogChunkDelay 在跟随/读取日志时每行写出后的延迟（慢响应/分块测试）。
	LogChunkDelay time.Duration
}

// Image 是可种子化的镜像描述。
type Image struct {
	ID          string
	RepoTags    []string
	RepoDigests []string
	Labels      map[string]string
	CreatedAt   time.Time
	Size        int64
	ParentID    string
	// Tar 是 GET /images/{name}/get 返回的合成归档（可选）。
	Tar []byte
}

// Endpoint 是网络内的容器端点。
type Endpoint struct {
	Name        string `json:"Name,omitempty"`
	IPv4Address string `json:"IPv4Address,omitempty"`
}

// Network 是可种子化的网络描述。
type Network struct {
	ID         string
	Name       string
	Driver     string
	Scope      string
	Internal   bool
	Attachable bool
	EnableIPv6 bool
	Labels     map[string]string
	Options    map[string]string
	Containers map[string]Endpoint
	CreatedAt  time.Time
}

// Volume 是可种子化的卷描述。
type Volume struct {
	Name       string
	Driver     string
	Mountpoint string
	Scope      string
	Labels     map[string]string
	Options    map[string]string
	CreatedAt  time.Time
}

// Event 是 Docker 事件流的一条事件。
type Event struct {
	Type     string `json:"Type"`
	Action   string `json:"Action"`
	Actor    Actor  `json:"Actor"`
	Scope    string `json:"scope,omitempty"`
	Time     int64  `json:"time"`
	TimeNano int64  `json:"timeNano"`
	// Status/ID 为旧客户端兼容别名（与 Action/Actor.ID 相同）。
	Status string `json:"status,omitempty"`
	ID     string `json:"id,omitempty"`
}

// Actor 是事件主体。
type Actor struct {
	ID         string            `json:"ID"`
	Attributes map[string]string `json:"Attributes,omitempty"`
}

// RequestRecord 是请求审计记录。
type RequestRecord struct {
	Time          time.Time
	Method        string
	Path          string // 去掉版本前缀后的规范化路径
	RawPath       string // 原始路径（含 /v1.xx 前缀）
	RawQuery      string
	APIVersion    string // 请求前缀版本（如 "1.47"），未带前缀为空
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
}

// Fault 是可注入的故障/响应覆盖。
type Fault struct {
	// Method 为空匹配任意方法。
	Method string
	// PathPrefix 匹配规范化路径前缀（不含 /v1.xx 前缀）。
	PathPrefix string
	// Match 可选自定义谓词（与 Method/PathPrefix 同时生效）。
	Match func(*http.Request) bool
	// Status 非 0 时直接以该状态码响应（ContentType 默认 application/json）。
	Status int
	// Body 为响应体原文；为空且 Status 非 0 时写 status text。
	Body string
	// ContentType 覆盖响应 Content-Type（可用于注入畸形响应）。
	ContentType string
	// Headers 附加响应头。
	Headers map[string]string
	// Delay 在处理前等待（尊重请求 ctx 取消）。
	Delay time.Duration
	// Drop 为 true 时直接中止连接（断连场景）。
	Drop bool
	// Times 生效次数：0 视为 1，负数表示无限次。
	Times int
}

type faultState struct {
	fault     Fault
	remaining int // <0 无限
	gone      bool
}

type customRoute struct {
	method  string
	prefix  string
	handler http.Handler
}

// execConfig 是 POST /containers/{id}/exec 的请求体（只保留常用字段）。
type execConfig struct {
	Cmd          []string `json:"Cmd"`
	Env          []string `json:"Env"`
	User         string   `json:"User"`
	WorkingDir   string   `json:"WorkingDir"`
	Privileged   bool     `json:"Privileged"`
	Tty          bool     `json:"Tty"`
	AttachStdin  bool     `json:"AttachStdin"`
	AttachStdout bool     `json:"AttachStdout"`
	AttachStderr bool     `json:"AttachStderr"`
	DetachKeys   string   `json:"DetachKeys"`
}

type execState struct {
	id          string
	containerID string
	cfg         execConfig
	started     bool
	exitCode    int
}
