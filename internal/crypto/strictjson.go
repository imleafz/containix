package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// strictJSONObjectCheck 验证 data 是单个合法 UTF-8 JSON 对象，并拒绝任何位置
// 的 null 值、重复字段与尾部多余内容（合法 JSON 空白允许）。具体字段与类型
// 由调用方继续校验。
func strictJSONObjectCheck(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid utf8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("expected JSON object")
	}
	if err := scanJSONObjectBody(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing content")
	}
	return nil
}

func scanJSONObjectBody(dec *json.Decoder) error {
	seen := make(map[string]bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok || seen[key] {
			return errors.New("duplicate or invalid field")
		}
		seen[key] = true
		if err := scanStrictJSONValue(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func scanStrictJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return errors.New("null value")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return scanJSONObjectBody(dec)
	case '[':
		for dec.More() {
			if err := scanStrictJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return errors.New("unexpected delimiter")
	}
}
