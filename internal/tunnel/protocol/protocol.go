// 包 protocol 定义 Agent 与隧道协议 v1 的协议常量、消息结构与帧编解码。
//
// 本包只承载规格级的纯数据编码与校验，不实现服务端或 Agent 的业务逻辑；
// 业务实现分别由 #75（服务端）与 #76（Agent）承接。规范文本见
// docs/zh-CN/specs/agent-tunnel-protocol-v1.md 与英文镜像。
// 本包只依赖标准库，可在 CGO_ENABLED=0 下运行。
package protocol

import (
	"encoding/base64"
	"strings"
	"time"
)

const (
	// ProtocolVersion 是隧道协议 v1 的版本号，对应控制面 version 字段与
	// nodes.protocol_version 的十进制字符串 "1"。
	ProtocolVersion = 1

	// TunnelSubprotocol 是 Agent 隧道 WebSocket 升级协商的子协议名。
	TunnelSubprotocol = "containix.tunnel.v1"
	// ExecBinarySubprotocol 是用户终端 WebSocket 二进制帧子协议名。
	ExecBinarySubprotocol = "containix.exec.binary.v1"
	// InternalSubprotocol 是多副本内部转发 WebSocket 的子协议名。
	InternalSubprotocol = "containix.internal.v1"
)

// 节点凭据格式常量（安全基线第 1 节）：cnxn_ + 32 字节 base64url（无填充）。
const (
	// NodeCredentialPrefix 是节点凭据明文前缀。
	NodeCredentialPrefix = "cnxn_"
	// NodeCredentialPayloadBytes 是节点凭据随机载荷字节数。
	NodeCredentialPayloadBytes = 32
	// NodeCredentialBase64Chars 是 32 字节无填充 base64url 的字符数。
	NodeCredentialBase64Chars = 43
	// NodeCredentialLength 是节点凭据明文字符总数：5 + 43 = 48。
	NodeCredentialLength = len(NodeCredentialPrefix) + NodeCredentialBase64Chars
)

// ValidNodeCredentialFormat 校验节点凭据明文格式：前缀 cnxn_、总长 48 字符、
// 43 字符无填充 base64url 且解码后恰为 32 字节。仅校验格式，不校验存在性或吊销状态。
func ValidNodeCredentialFormat(token string) bool {
	if len(token) != NodeCredentialLength || !strings.HasPrefix(token, NodeCredentialPrefix) {
		return false
	}
	payload := token[len(NodeCredentialPrefix):]
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	return err == nil && len(decoded) == NodeCredentialPayloadBytes
}

// 控制面长度前缀分帧常量。
const (
	// ControlLengthPrefixBytes 是 4 字节大端无符号长度前缀。
	ControlLengthPrefixBytes = 4
	// MaxControlMessageBytes 是控制面单条 JSON 消息（不含 4 字节前缀）上限。
	MaxControlMessageBytes = 64 * 1024
)

// 控制面消息类型常量。
const (
	MessageRegister        = "register"
	MessageRegistered      = "registered"
	MessageHeartbeat       = "heartbeat"
	MessageHeartbeatAck    = "heartbeat_ack"
	MessageCapabilities    = "capabilities"
	MessageCapabilitiesAck = "capabilities_ack"
	MessageDrain           = "drain"
	MessageDrainAck        = "drain_ack"
	MessageRevoke          = "revoke"
	MessageError           = "error"
)

// 能力名常量（v1 已知集合，字典序；未知能力名必须忽略而非拒绝）。
const (
	CapabilityDocker     = "docker"
	CapabilityFiles      = "files"
	CapabilityKubernetes = "kubernetes"
	CapabilityTCP        = "tcp"
)

// CapabilitiesV1 按字典序返回 v1 已知能力名；返回值副本可安全修改。
func CapabilitiesV1() []string {
	return []string{CapabilityDocker, CapabilityFiles, CapabilityKubernetes, CapabilityTCP}
}

// IsKnownCapability 判断能力名是否属于 v1 已知集合。
func IsKnownCapability(name string) bool {
	switch name {
	case CapabilityDocker, CapabilityFiles, CapabilityKubernetes, CapabilityTCP:
		return true
	default:
		return false
	}
}

// 传输复用与 yamux 配置常量（与官方默认值的对照见规范 §3.2）。
const (
	// YamuxAcceptBacklog 与官方默认值一致，限制等待 Accept 的流数量。
	YamuxAcceptBacklog = 256
	// YamuxMaxStreamWindowSize 双方配置的最大流接收窗口（1 MiB）；
	// 官方默认与初始窗口均为 256 KiB，新值通过 SYN/ACK 窗口更新宣告。
	YamuxMaxStreamWindowSize = 1 << 20
	// YamuxInitialStreamWindow 是 yamux 协议固定的初始窗口 256 KiB。
	YamuxInitialStreamWindow = 256 * 1024
	// YamuxHeaderBytes 是 yamux 帧头固定长度 12 字节。
	YamuxHeaderBytes = 12
	// MaxWebSocketMessageBytes 是隧道 WebSocket 单条二进制消息上限：
	// yamux 最大数据体 1 MiB 或 12 字节帧头。
	MaxWebSocketMessageBytes = YamuxMaxStreamWindowSize + YamuxHeaderBytes
	// MaxStreamsPerTunnel 是每条隧道允许的并发服务端发起数据流上限。
	MaxStreamsPerTunnel = 64
)

// 协议固定时长与开关常量；测试与实现必须使用同一组值。
const (
	YamuxEnableKeepAlive        = true
	YamuxKeepAliveInterval      = 15 * time.Second
	YamuxConnectionWriteTimeout = 10 * time.Second
	YamuxStreamOpenTimeout      = 15 * time.Second
	YamuxStreamCloseTimeout     = time.Duration(0)

	HeartbeatInterval    = 5 * time.Second
	HeartbeatTimeout     = 15 * time.Second
	OwnershipLeaseTTL    = 30 * time.Second
	OwnershipRenewPeriod = 10 * time.Second

	WebSocketPingInterval = 15 * time.Second
	WebSocketPongTimeout  = 10 * time.Second

	// RegisterSendTimeout 是 Agent 升级成功后发送 register 的期限（自升级起 5s）。
	RegisterSendTimeout = 5 * time.Second
	// RegisterTimeout 是服务端自升级起等待合法 register 的期限，
	// 也是 Agent 自发送 register 起等待 registered 的期限（均为 10s）。
	RegisterTimeout = 10 * time.Second

	ReconnectBase = 1 * time.Second
	ReconnectCap  = 60 * time.Second

	// TCPRelaySetupTimeout 是 TCP 中继自收到完整流前导起的总设置预算：
	// 包含目标解析、白名单校验、全部地址校验、TCP 连接与回送握手帧。
	TCPRelaySetupTimeout = 5 * time.Second
	// TCPRelayIdleTimeout 是 TCP 中继双向均无字节时的空闲关闭超时。
	TCPRelayIdleTimeout = 10 * time.Minute
	// TCPRelayWriteTimeout 是 TCP 中继单次写阻塞上限。
	TCPRelayWriteTimeout = 30 * time.Second
)

// WebSocket 关闭码常量：1000-1015 为 RFC 6455 定义；4401/4403/4408/4409
// 属于 4000-4999 私有范围，与安全基线统一。
const (
	CloseNormalClosure     = 1000
	CloseGoingAway         = 1001
	CloseProtocolError     = 1002
	CloseUnsupportedData   = 1003
	ClosePolicyViolation   = 1008
	CloseMessageTooBig     = 1009
	CloseInternalServerErr = 1011
	CloseUnauthenticated   = 4401
	CloseForbidden         = 4403
	CloseExpiredOrIdle     = 4408
	CloseOwnershipLost     = 4409
)

// CloseReason 返回各私有/标准关闭码的稳定短原因串（ASCII，≤123 字节）。
func CloseReason(code int) string {
	switch code {
	case CloseNormalClosure:
		return "normal"
	case CloseGoingAway:
		return "going_away"
	case CloseProtocolError:
		return "protocol_error"
	case CloseUnsupportedData:
		return "unsupported_data"
	case ClosePolicyViolation:
		return "policy_violation"
	case CloseMessageTooBig:
		return "message_too_big"
	case CloseInternalServerErr:
		return "internal_error"
	case CloseUnauthenticated:
		return "unauthenticated"
	case CloseForbidden:
		return "forbidden"
	case CloseExpiredOrIdle:
		return "timeout"
	case CloseOwnershipLost:
		return "ownership_lost"
	default:
		return "unknown"
	}
}

// 数据面流类型与流前导常量。
const (
	// StreamPrefaceMagic 是流前导魔数 "CNXS"（4 字节）。
	StreamPrefaceMagic = "CNXS"
	// StreamPrefaceHeaderBytes 是流前导头部长度：magic(4)+version(1)+
	// kind(1)+flags(2)+meta_len(4) = 12 字节。
	StreamPrefaceHeaderBytes = 4 + 1 + 1 + 2 + 4
	// MaxStreamMetaBytes 是流前导 meta JSON 上限。
	MaxStreamMetaBytes = 64 * 1024
)

// 数据面流类型（流前导 kind 字段）。
const (
	StreamKindDocker     byte = 0x01
	StreamKindKubernetes byte = 0x02
	StreamKindFiles      byte = 0x03
	StreamKindTCP        byte = 0x04
)

// ValidStreamKind 判断流类型是否属于 v1。
func ValidStreamKind(kind byte) bool {
	switch kind {
	case StreamKindDocker, StreamKindKubernetes, StreamKindFiles, StreamKindTCP:
		return true
	default:
		return false
	}
}

// TCP 中继握手状态字节：Agent 收到 preface 后先回一帧握手，连接成功为 0x00，
// 失败为 0x01 并在 meta JSON 中给出隧道错误码。
const (
	TCPHandshakeOK    byte = 0x00
	TCPHandshakeError byte = 0x01
)

// 节点文件通道 TLV 帧常量：[type(1)][length(4 大端)][payload]。
const (
	FileFrameHeaderBytes = 1 + 4
	MaxFileMetaBytes     = 64 * 1024
	MaxFileDataBytes     = 256 * 1024
	MaxFileFramePayload  = MaxFileDataBytes

	FileFrameMetadata byte = 0x01
	FileFrameData     byte = 0x02
	FileFrameEOF      byte = 0x03
)

// 内部转发 WebSocket 二进制帧类型：[frame_type(1)][payload]。
// DATA 负载上限覆盖“完整流前导（12 字节头 + 最大 64 KiB meta）”，
// 因此首条 DATA 始终可以一次携带最大流前导（12 + 65536 = 65548 字节）。
const (
	InternalFrameData  byte = 0x00
	InternalFrameFIN   byte = 0x01
	InternalFrameReset byte = 0x02

	MaxInternalDataBytes    = StreamPrefaceHeaderBytes + MaxStreamMetaBytes
	MaxInternalMessageBytes = 1 + MaxInternalDataBytes
)

// 用户终端 WebSocket 帧协议常量。
const (
	MaxExecMessageBytes = 64 * 1024
	MaxExecControlBytes = 4 * 1024
	ExecDataPayloadMax  = MaxExecMessageBytes - 1

	ExecStreamStdin  byte = 0x00
	ExecStreamStdout byte = 0x01
	ExecStreamStderr byte = 0x02
)
