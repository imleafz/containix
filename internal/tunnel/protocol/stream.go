package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// 流前导、TCP 握手与内部转发帧编解码错误。
var (
	ErrInvalidStreamPreface = errors.New("非法流前导")
	ErrStreamMetaTooLarge   = errors.New("流前导 meta 超过 64 KiB 上限")
	ErrInvalidStreamMeta    = errors.New("流前导 meta 必须是 JSON 对象")
	ErrInvalidTCPHandshake  = errors.New("非法 TCP 中继握手")
	ErrInvalidInternalFrame = errors.New("非法内部转发帧")
)

// StreamPreface 是服务端打开每个数据面流后发送的前导元数据。
type StreamPreface struct {
	Kind  byte
	Flags uint16
	Meta  json.RawMessage
}

// EncodeStreamPreface 编码流前导：magic(4)+version(1)+kind(1)+flags(2)+
// meta_len(4 大端)+meta JSON。v1 仅允许 flags=0，编码端同样拒绝非零 flags。
func EncodeStreamPreface(kind byte, flags uint16, meta []byte) ([]byte, error) {
	if !ValidStreamKind(kind) {
		return nil, fmt.Errorf("%w: kind=0x%02x", ErrInvalidStreamPreface, kind)
	}
	if flags != 0 {
		return nil, fmt.Errorf("%w: flags=0x%04x", ErrInvalidStreamPreface, flags)
	}
	trimmed := bytes.TrimSpace(meta)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if len(trimmed) > MaxStreamMetaBytes {
		return nil, ErrStreamMetaTooLarge
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, ErrInvalidStreamMeta
	}
	out := make([]byte, StreamPrefaceHeaderBytes+len(trimmed))
	copy(out[0:4], StreamPrefaceMagic)
	out[4] = ProtocolVersion
	out[5] = kind
	binary.BigEndian.PutUint16(out[6:8], flags)
	binary.BigEndian.PutUint32(out[8:12], uint32(len(trimmed)))
	copy(out[12:], trimmed)
	return out, nil
}

// ReadStreamPreface 读取并校验流前导；flags 在 v1 必须为 0。
func ReadStreamPreface(r io.Reader) (StreamPreface, error) {
	var hdr [StreamPrefaceHeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return StreamPreface{}, err
	}
	if string(hdr[0:4]) != StreamPrefaceMagic {
		return StreamPreface{}, fmt.Errorf("%w: magic=%q", ErrInvalidStreamPreface, string(hdr[0:4]))
	}
	if hdr[4] != ProtocolVersion {
		return StreamPreface{}, fmt.Errorf("%w: version=%d", ErrInvalidStreamPreface, hdr[4])
	}
	if !ValidStreamKind(hdr[5]) {
		return StreamPreface{}, fmt.Errorf("%w: kind=0x%02x", ErrInvalidStreamPreface, hdr[5])
	}
	flags := binary.BigEndian.Uint16(hdr[6:8])
	if flags != 0 {
		return StreamPreface{}, fmt.Errorf("%w: flags=0x%04x", ErrInvalidStreamPreface, flags)
	}
	n := binary.BigEndian.Uint32(hdr[8:12])
	if n == 0 {
		return StreamPreface{}, fmt.Errorf("%w: meta 长度不能为 0", ErrInvalidStreamPreface)
	}
	if n > MaxStreamMetaBytes {
		return StreamPreface{}, ErrStreamMetaTooLarge
	}
	meta := make([]byte, int(n))
	if _, err := io.ReadFull(r, meta); err != nil {
		return StreamPreface{}, err
	}
	if meta[0] != '{' || !json.Valid(meta) {
		return StreamPreface{}, ErrInvalidStreamMeta
	}
	return StreamPreface{Kind: hdr[5], Flags: flags, Meta: meta}, nil
}

// EncodeTCPHandshake 编码 TCP 中继握手帧：[status(1)][meta_len(4 大端)][meta JSON]。
func EncodeTCPHandshake(status byte, meta []byte) ([]byte, error) {
	if status != TCPHandshakeOK && status != TCPHandshakeError {
		return nil, fmt.Errorf("%w: status=0x%02x", ErrInvalidTCPHandshake, status)
	}
	trimmed := bytes.TrimSpace(meta)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if len(trimmed) > MaxStreamMetaBytes {
		return nil, ErrStreamMetaTooLarge
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, ErrInvalidStreamMeta
	}
	out := make([]byte, 5+len(trimmed))
	out[0] = status
	binary.BigEndian.PutUint32(out[1:5], uint32(len(trimmed)))
	copy(out[5:], trimmed)
	return out, nil
}

// ReadTCPHandshake 读取 TCP 中继握手帧。
func ReadTCPHandshake(r io.Reader) (status byte, meta json.RawMessage, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[0] != TCPHandshakeOK && hdr[0] != TCPHandshakeError {
		return 0, nil, fmt.Errorf("%w: status=0x%02x", ErrInvalidTCPHandshake, hdr[0])
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n == 0 || n > MaxStreamMetaBytes {
		return 0, nil, fmt.Errorf("%w: meta_len=%d", ErrInvalidTCPHandshake, n)
	}
	meta = make([]byte, int(n))
	if _, err := io.ReadFull(r, meta); err != nil {
		return 0, nil, err
	}
	if meta[0] != '{' || !json.Valid(meta) {
		return 0, nil, ErrInvalidStreamMeta
	}
	return hdr[0], meta, nil
}

// EncodeInternalFrame 编码内部转发 WebSocket 二进制帧：[type(1)][payload]。
// DATA 帧负载必须为 1..MaxInternalDataBytes（65548 字节，覆盖最大流前导）；
// FIN/RESET 帧必须为空负载。
func EncodeInternalFrame(kind byte, data []byte) ([]byte, error) {
	switch kind {
	case InternalFrameData:
		if len(data) == 0 || len(data) > MaxInternalDataBytes {
			return nil, fmt.Errorf("%w: data=%d", ErrInvalidInternalFrame, len(data))
		}
	case InternalFrameFIN, InternalFrameReset:
		if len(data) != 0 {
			return nil, fmt.Errorf("%w: 控制帧不能带负载", ErrInvalidInternalFrame)
		}
	default:
		return nil, fmt.Errorf("%w: type=0x%02x", ErrInvalidInternalFrame, kind)
	}
	out := make([]byte, 1+len(data))
	out[0] = kind
	copy(out[1:], data)
	return out, nil
}

// DecodeInternalFrame 解析内部转发 WebSocket 二进制帧。
// DATA 帧负载必须为 1..MaxInternalDataBytes；FIN/RESET 帧必须为空负载。
func DecodeInternalFrame(frame []byte) (kind byte, data []byte, err error) {
	if len(frame) < 1 {
		return 0, nil, fmt.Errorf("%w: 空帧", ErrInvalidInternalFrame)
	}
	kind = frame[0]
	data = frame[1:]
	switch kind {
	case InternalFrameData:
		if len(data) == 0 || len(data) > MaxInternalDataBytes {
			return 0, nil, fmt.Errorf("%w: data=%d", ErrInvalidInternalFrame, len(data))
		}
	case InternalFrameFIN, InternalFrameReset:
		if len(data) != 0 {
			return 0, nil, fmt.Errorf("%w: 控制帧不能带负载", ErrInvalidInternalFrame)
		}
	default:
		return 0, nil, fmt.Errorf("%w: type=0x%02x", ErrInvalidInternalFrame, kind)
	}
	return kind, data, nil
}
