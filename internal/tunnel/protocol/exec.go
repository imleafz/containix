package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// 用户终端帧协议编解码错误。
var (
	ErrInvalidExecFrame    = errors.New("非法终端帧")
	ErrExecMessageTooLarge = errors.New("终端消息超过 64 KiB 上限")
	ErrExecControlTooLarge = errors.New("终端控制消息超过 4 KiB 上限")
	ErrInvalidExecControl  = errors.New("非法终端控制消息")
	ErrInvalidExecStreamID = errors.New("非法终端流标识")
)

// ResizeControl 是终端改大小控制消息（文本帧 JSON，二进制与旧文本模式共用）。
type ResizeControl struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

// ExitControl 是服务端通知进程退出码的控制消息（仅二进制协议）。
type ExitControl struct {
	Type   string `json:"type"`
	Code   int    `json:"code"`
	Signal string `json:"signal,omitempty"`
}

// ErrorControl 是服务端在关闭前发送的错误控制消息（仅二进制协议）。
type ErrorControl struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ValidExecStreamID 判断二进制帧流标识：0=stdin，1=stdout，2=stderr。
func ValidExecStreamID(id byte) bool {
	return id == ExecStreamStdin || id == ExecStreamStdout || id == ExecStreamStderr
}

// NewResizeControl 构造并按字段范围校验 resize 控制消息。
func NewResizeControl(cols, rows int) (ResizeControl, error) {
	if cols < 1 || cols > 65535 || rows < 1 || rows > 65535 {
		return ResizeControl{}, fmt.Errorf("%w: cols/rows 必须在 1..65535", ErrInvalidExecControl)
	}
	return ResizeControl{Type: "resize", Cols: cols, Rows: rows}, nil
}

// EncodeExecBinaryFrame 编码二进制帧：[stream_id(1)][data...]，总长 ≤64 KiB。
func EncodeExecBinaryFrame(streamID byte, data []byte) ([]byte, error) {
	if !ValidExecStreamID(streamID) {
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidExecStreamID, streamID)
	}
	if len(data) > ExecDataPayloadMax {
		return nil, ErrExecMessageTooLarge
	}
	out := make([]byte, 1+len(data))
	out[0] = streamID
	copy(out[1:], data)
	return out, nil
}

// DecodeExecBinaryFrame 解码二进制帧，返回流标识与数据切片。
func DecodeExecBinaryFrame(frame []byte) (streamID byte, data []byte, err error) {
	if len(frame) < 1 {
		return 0, nil, fmt.Errorf("%w: 空帧", ErrInvalidExecFrame)
	}
	if len(frame) > MaxExecMessageBytes {
		return 0, nil, ErrExecMessageTooLarge
	}
	streamID = frame[0]
	if !ValidExecStreamID(streamID) {
		return 0, nil, fmt.Errorf("%w: 0x%02x", ErrInvalidExecStreamID, streamID)
	}
	return streamID, frame[1:], nil
}

// EncodeExecControl 编码终端控制 JSON 文本消息并校验 ≤4 KiB、UTF-8 与字段范围。
// 仅接受 ResizeControl（resize）、ExitControl（exit）、ErrorControl（error）三种
// 值类型；map、string、指针、未知类型一律拒绝，避免绕过严格字段校验。
func EncodeExecControl(v any) ([]byte, error) {
	switch c := v.(type) {
	case ResizeControl:
		if c.Type != "resize" || c.Cols < 1 || c.Cols > 65535 || c.Rows < 1 || c.Rows > 65535 {
			return nil, fmt.Errorf("%w: 非法 resize 控制消息", ErrInvalidExecControl)
		}
	case ExitControl:
		if c.Type != "exit" || c.Code < 0 || c.Code > 255 {
			return nil, fmt.Errorf("%w: 非法 exit 控制消息", ErrInvalidExecControl)
		}
	case ErrorControl:
		if c.Type != "error" || c.Code == "" {
			return nil, fmt.Errorf("%w: 非法 error 控制消息", ErrInvalidExecControl)
		}
	default:
		return nil, fmt.Errorf("%w: 不支持的控制消息类型 %T", ErrInvalidExecControl, v)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("编码终端控制消息: %w", err)
	}
	if len(raw) > MaxExecControlBytes {
		return nil, ErrExecControlTooLarge
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: 非 UTF-8", ErrInvalidExecControl)
	}
	return raw, nil
}

// decodeExecControlStrict 严格解码单个控制 JSON 对象：拒绝未知字段与尾部多余数据。
func decodeExecControlStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("存在多余数据")
	}
	return nil
}

// DecodeExecControl 解析终端控制 JSON 文本消息，拒绝超限、未知字段与非对象。
func DecodeExecControl(frame []byte) (typ string, err error) {
	if len(frame) > MaxExecControlBytes {
		return "", ErrExecControlTooLarge
	}
	if !utf8.Valid(frame) {
		return "", fmt.Errorf("%w: 非 UTF-8", ErrInvalidExecControl)
	}
	trimmed := bytes.TrimSpace(frame)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", fmt.Errorf("%w: 必须是 JSON 对象", ErrInvalidExecControl)
	}
	var probe struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidExecControl, err)
	}
	switch probe.Type {
	case "resize":
		var r ResizeControl
		if err := decodeExecControlStrict(trimmed, &r); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidExecControl, err)
		}
		if r.Cols < 1 || r.Cols > 65535 || r.Rows < 1 || r.Rows > 65535 {
			return "", fmt.Errorf("%w: cols/rows 越界", ErrInvalidExecControl)
		}
		return "resize", nil
	case "exit":
		var e ExitControl
		if err := decodeExecControlStrict(trimmed, &e); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidExecControl, err)
		}
		if e.Code < 0 || e.Code > 255 {
			return "", fmt.Errorf("%w: exit code 越界", ErrInvalidExecControl)
		}
		return "exit", nil
	case "error":
		var e ErrorControl
		if err := decodeExecControlStrict(trimmed, &e); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidExecControl, err)
		}
		if e.Code == "" {
			return "", fmt.Errorf("%w: 缺少 code", ErrInvalidExecControl)
		}
		return "error", nil
	default:
		return "", fmt.Errorf("%w: 未知 type %q", ErrInvalidExecControl, probe.Type)
	}
}

// DecodeLegacyResize 识别旧文本模式下的 resize 控制帧：仅当文本帧是严格符合
// ResizeControl 结构（无额外字段、cols/rows 在 1..65535）的 JSON 对象且
// type=resize 时返回 ok=true；否则按普通终端输入处理（ok=false）。
func DecodeLegacyResize(frame []byte) (ResizeControl, bool) {
	if len(frame) > MaxExecControlBytes || !utf8.Valid(frame) {
		return ResizeControl{}, false
	}
	trimmed := bytes.TrimSpace(frame)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ResizeControl{}, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil || len(raw) != 3 {
		return ResizeControl{}, false
	}
	for _, key := range []string{"type", "cols", "rows"} {
		if _, ok := raw[key]; !ok {
			return ResizeControl{}, false
		}
	}
	var r ResizeControl
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return ResizeControl{}, false
	}
	if r.Type != "resize" || r.Cols < 1 || r.Cols > 65535 || r.Rows < 1 || r.Rows > 65535 {
		return ResizeControl{}, false
	}
	return r, true
}
