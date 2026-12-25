package core

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// RFC3339MillisLayout 是 API 时间戳与请求时间的唯一允许格式：UTC、固定 3 位毫秒。
const RFC3339MillisLayout = "2006-01-02T15:04:05.000Z"

// Millis 是 UTC 毫秒时间戳，与 schema 中 INTEGER/BIGINT 的 *_at 列一致。
// 零值 0 表示"未设置/NULL"：JSON 输出为 null，String 为空字符串，
// SQL Value() 返回 nil 以与 Scan(nil) 往返一致（写入 NOT NULL 列会被数据库拒绝）。
type Millis int64

const ZeroMillis Millis = 0

var (
	// ErrInvalidTimestamp 表示时间戳不是合法的 RFC 3339 UTC 毫秒字符串。
	ErrInvalidTimestamp = errors.New("core: invalid UTC millisecond timestamp")
	// ErrInvalidMillisValue 表示数据库驱动传入了无法转换为毫秒的时间值。
	ErrInvalidMillisValue = errors.New("core: invalid millisecond value")
)

// NowMillis 返回当前 UTC 毫秒时间戳。
func NowMillis() Millis { return Millis(time.Now().UnixMilli()) }

// MillisFromTime 将 time.Time 转换为 UTC 毫秒时间戳。
func MillisFromTime(t time.Time) Millis { return Millis(t.UnixMilli()) }

// Time 转换为 UTC time.Time。
func (m Millis) Time() time.Time { return time.UnixMilli(int64(m)).UTC() }

// IsZero 报告是否为零值（未设置）。
func (m Millis) IsZero() bool { return m == ZeroMillis }

// Format 格式化为 RFC 3339 UTC 毫秒字符串；零值格式化为 1970-01-01T00:00:00.000Z。
func (m Millis) Format() string { return m.Time().Format(RFC3339MillisLayout) }

// String 返回字符串表示；零值返回空字符串。
func (m Millis) String() string {
	if m.IsZero() {
		return ""
	}
	return m.Format()
}

// Compare 比较两个时间戳，返回 -1/0/1。
func (m Millis) Compare(other Millis) int {
	switch {
	case m < other:
		return -1
	case m > other:
		return 1
	default:
		return 0
	}
}

// Add 返回加上时长后的毫秒时间戳（按毫秒截断）。
func (m Millis) Add(d time.Duration) Millis { return m + Millis(d/time.Millisecond) }

// ParseRFC3339Millis 严格解析 RFC 3339 UTC 毫秒字符串（24 字符、Z 结尾、3 位小数）。
func ParseRFC3339Millis(s string) (Millis, error) {
	if len(s) != len(RFC3339MillisLayout) || !strings.HasSuffix(s, "Z") || s[19] != '.' {
		return ZeroMillis, fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
	}
	for i := range s {
		if i == 4 || i == 7 || i == 10 || i == 13 || i == 16 || i == 19 || i == 23 {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return ZeroMillis, fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
		}
	}
	t, err := time.Parse(RFC3339MillisLayout, s)
	if err != nil {
		return ZeroMillis, fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
	}
	if t.Format(RFC3339MillisLayout) != s {
		return ZeroMillis, fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
	}
	return MillisFromTime(t), nil
}

// ParseMillis 解析数据库或配置中的十进制 UTC 毫秒整数。
func ParseMillis(s string) (Millis, error) {
	if s == "" || (s[0] == '-' && len(s) == 1) {
		return ZeroMillis, fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
	}
	start := 0
	if s[0] == '-' {
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return ZeroMillis, fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return ZeroMillis, fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
	}
	return Millis(v), nil
}

// MarshalJSON 将零值编码为 null，非零值编码为 RFC 3339 UTC 毫秒字符串。
func (m Millis) MarshalJSON() ([]byte, error) {
	if m.IsZero() {
		return []byte("null"), nil
	}
	return json.Marshal(m.Format())
}

// UnmarshalJSON 接受 null 或 RFC 3339 UTC 毫秒字符串，拒绝其它形式。
func (m *Millis) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "null" {
		*m = ZeroMillis
		return nil
	}
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return fmt.Errorf("%w: expected RFC 3339 UTC millisecond string", ErrInvalidTimestamp)
	}
	parsed, err := ParseRFC3339Millis(s[1 : len(s)-1])
	if err != nil {
		return err
	}
	*m = parsed
	return nil
}

// Value 实现 driver.Valuer：零值返回 nil（未设置/NULL），非零写入毫秒整数
// （SQLite INTEGER / PostgreSQL BIGINT），与 Scan(nil) 形成对称往返。
func (m Millis) Value() (driver.Value, error) {
	if m.IsZero() {
		return nil, nil
	}
	return int64(m), nil
}

// Scan 实现 sql.Scanner，接受 *_at 整型列或 NULL。
func (m *Millis) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*m = ZeroMillis
		return nil
	case int64:
		*m = Millis(v)
		return nil
	case int:
		*m = Millis(v)
		return nil
	case []byte:
		parsed, err := ParseMillis(string(v))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidMillisValue, err)
		}
		*m = parsed
		return nil
	case string:
		parsed, err := ParseMillis(v)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidMillisValue, err)
		}
		*m = parsed
		return nil
	default:
		return fmt.Errorf("%w: %T", ErrInvalidMillisValue, src)
	}
}
