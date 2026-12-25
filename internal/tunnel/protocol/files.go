package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// 节点文件通道编解码错误。
var (
	ErrInvalidFileFrame  = errors.New("非法节点文件帧")
	ErrFileFrameTooLarge = errors.New("节点文件帧负载超过上限")
)

// EncodeFileFrame 编码节点文件 TLV 帧：[type(1)][length(4 大端)][payload]。
func EncodeFileFrame(typ byte, payload []byte) ([]byte, error) {
	switch typ {
	case FileFrameMetadata:
		if len(payload) == 0 || len(payload) > MaxFileMetaBytes {
			return nil, fmt.Errorf("%w: metadata=%d", ErrInvalidFileFrame, len(payload))
		}
		if payload[0] != '{' || !json.Valid(payload) {
			return nil, fmt.Errorf("%w: metadata 必须是 JSON 对象", ErrInvalidFileFrame)
		}
	case FileFrameData:
		if len(payload) == 0 || len(payload) > MaxFileDataBytes {
			return nil, fmt.Errorf("%w: data=%d", ErrInvalidFileFrame, len(payload))
		}
	case FileFrameEOF:
		if len(payload) != 0 {
			return nil, fmt.Errorf("%w: EOF 帧不能带负载", ErrInvalidFileFrame)
		}
	default:
		return nil, fmt.Errorf("%w: type=0x%02x", ErrInvalidFileFrame, typ)
	}
	if len(payload) > MaxFileFramePayload {
		return nil, ErrFileFrameTooLarge
	}
	out := make([]byte, FileFrameHeaderBytes+len(payload))
	out[0] = typ
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out, nil
}

// ReadFileFrame 读取并校验节点文件 TLV 帧。
func ReadFileFrame(r io.Reader) (typ byte, payload []byte, err error) {
	var hdr [FileFrameHeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	typ = hdr[0]
	n := binary.BigEndian.Uint32(hdr[1:5])
	switch typ {
	case FileFrameMetadata:
		if n == 0 || n > MaxFileMetaBytes {
			return 0, nil, fmt.Errorf("%w: metadata=%d", ErrInvalidFileFrame, n)
		}
	case FileFrameData:
		if n == 0 || n > MaxFileDataBytes {
			return 0, nil, fmt.Errorf("%w: data=%d", ErrInvalidFileFrame, n)
		}
	case FileFrameEOF:
		if n != 0 {
			return 0, nil, fmt.Errorf("%w: EOF 帧不能带负载", ErrInvalidFileFrame)
		}
	default:
		return 0, nil, fmt.Errorf("%w: type=0x%02x", ErrInvalidFileFrame, typ)
	}
	if n > MaxFileFramePayload {
		return 0, nil, ErrFileFrameTooLarge
	}
	if n == 0 {
		return typ, nil, nil
	}
	payload = make([]byte, int(n))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if typ == FileFrameMetadata && (payload[0] != '{' || !json.Valid(payload)) {
		return 0, nil, fmt.Errorf("%w: metadata 必须是 JSON 对象", ErrInvalidFileFrame)
	}
	return typ, payload, nil
}
