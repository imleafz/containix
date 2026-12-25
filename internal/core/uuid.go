package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// UUID 是 16 字节的 UUIDv7 业务标识（RFC 9562 §6.2）。
// 前 48 位为 Unix UTC 毫秒时间戳，随后 12 位 rand_a（版本 7），
// 2 位变体 10 与 62 位 rand_b；字节序天然按时间递增排序。
type UUID [16]byte

const (
	uuidVersion7 = 0x70
	uuidVariant  = 0x80
	maxRandA     = 0x0fff
	maxRandB     = (uint64(1) << 62) - 1
	uuidTextLen  = 36
)

var (
	// ErrInvalidUUID 表示字符串不是规范的小写 UUIDv7。
	ErrInvalidUUID = errors.New("core: invalid UUIDv7")
	// ErrRandomSource 表示随机数源读取失败（fail-closed）。
	ErrRandomSource = errors.New("core: random source failed")
)

var defaultGenerator = NewGenerator(func() int64 { return time.Now().UnixMilli() }, rand.Reader)

// NewUUIDv7 生成单个单调递增的 UUIDv7；随机源失败时返回错误。
func NewUUIDv7() (UUID, error) { return defaultGenerator.Generate() }

// MustUUIDv7 生成 UUIDv7，随机源失败时 panic（仅用于启动/测试的不可恢复路径）。
func MustUUIDv7() UUID {
	id, err := NewUUIDv7()
	if err != nil {
		panic(err)
	}
	return id
}

// Generator 是线程安全的单调 UUIDv7 生成器。
// 同一毫秒内递增随机位；时钟回退时沿用上次毫秒并递增随机位，保证输出严格单调。
// 随机位耗尽时进位到下一毫秒，仍保持单调递增。
type Generator struct {
	mu     sync.Mutex
	clock  func() int64
	random io.Reader
	lastMS int64
	randA  uint16 // 12 bit
	randB  uint64 // 62 bit
	init   bool
}

// NewGenerator 使用注入的毫秒时钟与随机源构造生成器。
// clock 返回 Unix UTC 毫秒；random 为 nil 时使用 crypto/rand.Reader。
func NewGenerator(clock func() int64, random io.Reader) *Generator {
	if clock == nil {
		clock = func() int64 { return time.Now().UnixMilli() }
	}
	if random == nil {
		random = rand.Reader
	}
	return &Generator{clock: clock, random: random}
}

// Generate 生成下一个单调递增的 UUIDv7。
func (g *Generator) Generate() (UUID, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.clock()
	var a uint16
	var b uint64

	fresh := !g.init || now > g.lastMS
	if fresh {
		var buf [10]byte
		if _, err := io.ReadFull(g.random, buf[:]); err != nil {
			return UUID{}, fmt.Errorf("%w: %v", ErrRandomSource, err)
		}
		a = uint16(buf[0])<<4 | uint16(buf[1]>>4)
		a &= maxRandA
		b = uint64(buf[1]&0x0f)<<60 |
			uint64(buf[2])<<52 | uint64(buf[3])<<44 |
			uint64(buf[4])<<36 | uint64(buf[5])<<28 |
			uint64(buf[6])<<20 | uint64(buf[7])<<12 |
			uint64(buf[8])<<4 | uint64(buf[9]>>4)
		b &= maxRandB
		g.lastMS = now
	} else {
		// 同一毫秒或时钟回退：沿用上次毫秒并递增 74 位随机空间。
		a, b = g.randA, g.randB
		b++
		if b > maxRandB {
			b = 0
			a++
			if a > maxRandA {
				a = 0
				g.lastMS++
			}
		}
	}
	g.randA, g.randB, g.init = a, b, true

	var out UUID
	ts := uint64(g.lastMS)
	out[0] = byte(ts >> 40)
	out[1] = byte(ts >> 32)
	out[2] = byte(ts >> 24)
	out[3] = byte(ts >> 16)
	out[4] = byte(ts >> 8)
	out[5] = byte(ts)
	out[6] = uuidVersion7 | byte((a>>8)&0x0f)
	out[7] = byte(a)
	out[8] = uuidVariant | byte((b>>56)&0x3f)
	out[9] = byte(b >> 48)
	out[10] = byte(b >> 40)
	out[11] = byte(b >> 32)
	out[12] = byte(b >> 24)
	out[13] = byte(b >> 16)
	out[14] = byte(b >> 8)
	out[15] = byte(b)
	return out, nil
}

// ParseUUIDv7 严格解析规范的小写 UUIDv7 字符串，校验版本、变体与连字符位置。
func ParseUUIDv7(s string) (UUID, error) {
	var id UUID
	if len(s) != uuidTextLen || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return UUID{}, fmt.Errorf("%w: %q", ErrInvalidUUID, s)
	}
	var raw [32]byte
	for i, j := 0, 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return UUID{}, fmt.Errorf("%w: %q", ErrInvalidUUID, s)
		}
		raw[j] = c
		j++
	}
	if _, err := hex.Decode(id[:], raw[:]); err != nil {
		return UUID{}, fmt.Errorf("%w: %q", ErrInvalidUUID, s)
	}
	if id.Version() != 7 || id.Variant() != uuidVariant {
		return UUID{}, fmt.Errorf("%w: %q", ErrInvalidUUID, s)
	}
	return id, nil
}

// ValidateUUIDv7 报告 s 是否为合法 UUIDv7 字符串。
func ValidateUUIDv7(s string) bool {
	_, err := ParseUUIDv7(s)
	return err == nil
}

// Version 返回 UUID 版本号（合法 UUIDv7 为 7）。
func (u UUID) Version() byte { return u[6] >> 4 }

// Variant 返回 RFC 4122 变体最高位字节（合法为 0x80..0xbf）。
func (u UUID) Variant() byte { return u[8] & 0xc0 }

// IsZero 报告是否为全零 UUID。
func (u UUID) IsZero() bool { return u == UUID{} }

// Time 返回嵌入的 48 位 UTC 毫秒时间戳。
func (u UUID) Time() Millis {
	ts := uint64(u[5]) | uint64(u[4])<<8 | uint64(u[3])<<16 |
		uint64(u[2])<<24 | uint64(u[1])<<32 | uint64(u[0])<<40
	return Millis(ts)
}

// Compare 按字节序（与 UUIDv7 时间序一致）比较两个 UUID。
func (u UUID) Compare(other UUID) int {
	for i := range u {
		switch {
		case u[i] < other[i]:
			return -1
		case u[i] > other[i]:
			return 1
		}
	}
	return 0
}

// String 返回规范小写 UUID 字符串（零值为 36 个 '0'）。
func (u UUID) String() string {
	var out [36]byte
	hex.Encode(out[0:8], u[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], u[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], u[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], u[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], u[10:16])
	return string(out[:])
}

// MarshalText 实现 encoding.TextMarshaler。
func (u UUID) MarshalText() ([]byte, error) { return []byte(u.String()), nil }

// UnmarshalText 实现 encoding.TextUnmarshaler，仅接受合法 UUIDv7。
func (u *UUID) UnmarshalText(text []byte) error {
	parsed, err := ParseUUIDv7(string(text))
	if err != nil {
		return err
	}
	*u = parsed
	return nil
}

// MarshalJSON 序列化为 JSON 字符串。
func (u UUID) MarshalJSON() ([]byte, error) { return []byte(`"` + u.String() + `"`), nil }

// UnmarshalJSON 严格反序列化为 UUIDv7。
func (u *UUID) UnmarshalJSON(data []byte) error {
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return fmt.Errorf("%w: expected JSON string", ErrInvalidUUID)
	}
	return u.UnmarshalText(data[1 : len(data)-1])
}
