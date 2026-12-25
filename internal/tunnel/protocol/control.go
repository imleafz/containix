package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// 控制面编解码错误。
var (
	ErrControlMessageTooLarge = errors.New("控制面消息超过 64 KiB 上限")
	ErrControlMessageEmpty    = errors.New("控制面消息长度不能为 0")
	ErrUnsupportedVersion     = errors.New("不支持的控制面协议版本")
	ErrUnknownMessageType     = errors.New("未知的控制面消息类型")
	ErrInvalidPayload         = errors.New("控制面 payload 必须是 JSON 对象")
)

// Envelope 是控制面 JSON 消息外壳。
type Envelope struct {
	Version int             `json:"version"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// 控制面各类 payload 的字段结构；字段名即线级 JSON 契约。
type (
	// RegisterPayload 由 Agent 在控制流首条消息发送。
	RegisterPayload struct {
		NodeID          string   `json:"node_id"`
		AgentVersion    string   `json:"agent_version"`
		ProtocolVersion int      `json:"protocol_version"`
		Capabilities    []string `json:"capabilities"`
		OS              string   `json:"os,omitempty"`
		Arch            string   `json:"arch,omitempty"`
	}

	// RegisteredPayload 由服务端确认注册并下发心跳参数与生效能力。
	RegisteredPayload struct {
		SessionID            string   `json:"session_id"`
		NodeID               string   `json:"node_id"`
		EnvironmentID        string   `json:"environment_id"`
		ProtocolVersion      int      `json:"protocol_version"`
		ServerTime           string   `json:"server_time"`
		HeartbeatIntervalMS  int      `json:"heartbeat_interval_ms"`
		HeartbeatTimeoutMS   int      `json:"heartbeat_timeout_ms"`
		AcceptedCapabilities []string `json:"accepted_capabilities"`
	}

	// HeartbeatPayload 由 Agent 每 5 秒发送，seq 在单次隧道会话内从 1 严格递增。
	HeartbeatPayload struct {
		Seq    uint64 `json:"seq"`
		SentAt string `json:"sent_at"`
	}

	// HeartbeatAckPayload 由服务端回显 seq 并携带服务端时间。
	HeartbeatAckPayload struct {
		Seq        uint64 `json:"seq"`
		ServerTime string `json:"server_time"`
	}

	// CapabilitiesPayload 是 Agent 上报的完整能力快照。
	CapabilitiesPayload struct {
		Capabilities []string `json:"capabilities"`
	}

	// CapabilitiesAckPayload 是服务端接受后的已知能力集合。
	CapabilitiesAckPayload struct {
		Accepted  []string `json:"accepted"`
		UpdatedAt string   `json:"updated_at"`
	}

	// DrainPayload 由服务端在副本排空/维护前发送。
	DrainPayload struct {
		Reason        string `json:"reason"`
		GracePeriodMS int    `json:"grace_period_ms"`
	}

	// DrainAckPayload 是 Agent 对 drain 的确认。
	DrainAckPayload struct {
		DrainedAt string `json:"drained_at"`
	}

	// RevokePayload 由服务端在凭据轮换/吊销或节点吊销时发送。
	RevokePayload struct {
		Reason    string `json:"reason"`
		RevokedAt string `json:"revoked_at"`
	}

	// ErrorPayload 是控制面与流级错误共用的稳定错误描述。
	ErrorPayload struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		Retryable bool   `json:"retryable"`
	}
)

// ValidMessageType 判断控制面 type 是否属于 v1 集合。
func ValidMessageType(typ string) bool {
	switch typ {
	case MessageRegister, MessageRegistered,
		MessageHeartbeat, MessageHeartbeatAck,
		MessageCapabilities, MessageCapabilitiesAck,
		MessageDrain, MessageDrainAck,
		MessageRevoke, MessageError:
		return true
	default:
		return false
	}
}

// NewEnvelope 构造一个 v1 控制面消息信封，payload 必须可编码为 JSON 对象。
func NewEnvelope(typ string, payload any) (Envelope, error) {
	if !ValidMessageType(typ) {
		return Envelope{}, fmt.Errorf("%w: %q", ErrUnknownMessageType, typ)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("编码控制面 payload: %w", err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Envelope{}, ErrInvalidPayload
	}
	return Envelope{Version: ProtocolVersion, Type: typ, Payload: trimmed}, nil
}

// MarshalEnvelope 将信封编码为紧凑 JSON 对象（不含长度前缀）。
func MarshalEnvelope(env Envelope) ([]byte, error) {
	if env.Version != ProtocolVersion {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVersion, env.Version)
	}
	if !ValidMessageType(env.Type) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownMessageType, env.Type)
	}
	trimmed := bytes.TrimSpace(env.Payload)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, ErrInvalidPayload
	}
	env.Payload = trimmed
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("编码控制面信封: %w", err)
	}
	if len(raw) > MaxControlMessageBytes {
		return nil, ErrControlMessageTooLarge
	}
	return raw, nil
}

// WriteControlFrame 以单次 Write 写入完整帧（4 字节大端长度前缀 + JSON 信封），
// 避免长度头与 JSON 分成两次写导致分帧交错；短写返回 io.ErrShortWrite。
// 并发调用共享同一 Writer 时必须由调用方串行化（yamux Stream 的 Write 自身串行）。
func WriteControlFrame(w io.Writer, env Envelope) error {
	raw, err := MarshalEnvelope(env)
	if err != nil {
		return err
	}
	frame := make([]byte, ControlLengthPrefixBytes+len(raw))
	binary.BigEndian.PutUint32(frame[:ControlLengthPrefixBytes], uint32(len(raw)))
	copy(frame[ControlLengthPrefixBytes:], raw)
	n, err := w.Write(frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

// ReadControlFrame 读取一帧控制面消息；拒绝 0 长度、超限与非法 JSON/字段。
// 未知的额外顶层字段按前向兼容规则被忽略；type/payload 严格校验。
func ReadControlFrame(r io.Reader) (Envelope, error) {
	var hdr [ControlLengthPrefixBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Envelope{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return Envelope{}, ErrControlMessageEmpty
	}
	if n > MaxControlMessageBytes {
		return Envelope{}, ErrControlMessageTooLarge
	}
	buf := make([]byte, int(n))
	if _, err := io.ReadFull(r, buf); err != nil {
		return Envelope{}, err
	}
	return UnmarshalEnvelope(buf)
}

// UnmarshalEnvelope 解析单条控制面 JSON 信封并校验 version/type/payload。
func UnmarshalEnvelope(raw []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Envelope{}, fmt.Errorf("解析控制面 JSON: %w", err)
	}
	if env.Version != ProtocolVersion {
		return Envelope{}, fmt.Errorf("%w: %d", ErrUnsupportedVersion, env.Version)
	}
	if !ValidMessageType(env.Type) {
		return Envelope{}, fmt.Errorf("%w: %q", ErrUnknownMessageType, env.Type)
	}
	trimmed := bytes.TrimSpace(env.Payload)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return Envelope{}, ErrInvalidPayload
	}
	env.Payload = trimmed
	return env, nil
}

// DecodePayload 将信封 payload 解码到目标结构，拒绝未知字段。
func DecodePayload(env Envelope, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(env.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("解码控制面 payload: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("解码控制面 payload: 存在多余数据")
	}
	return nil
}
