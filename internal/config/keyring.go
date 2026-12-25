package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/opsbaseline"
)

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type keyringFile struct {
	Version int            `json:"version"`
	Keys    []keyringEntry `json:"keys"`
}

type keyringEntry struct {
	ID        string  `json:"id"`
	Purpose   string  `json:"purpose"`
	Alg       string  `json:"alg"`
	State     string  `json:"state"`
	Material  *string `json:"material"`
	CreatedAt string  `json:"created_at"`
	NotAfter  string  `json:"not_after"`
}

// validateKeyringFile 对 CONTAINIX_KEYRING_FILE 执行 #38 的只读启动校验
// （v1 JSON 严格解析、条目/用途/算法/材料/主用唯一性）；运行期加载与轮换由 #41 实现。
// 返回值表示是否存在 cursor 用途的主用密钥。
func validateKeyringFile(path string) (bool, error) {
	env := opsbaseline.EnvKeyringFile
	f, err := os.Open(path)
	if err != nil {
		return false, invalid(env, "must be a readable regular file")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false, invalid(env, "must be a readable regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, crypto.MaxKeyringFileBytes+1))
	if err != nil || len(data) > crypto.MaxKeyringFileBytes {
		return false, invalid(env, "must be at most 256 KiB")
	}
	if err := checkStrictJSON(data); err != nil {
		return false, invalid(env, "must be strict JSON v1 without unknown, duplicate or null fields")
	}

	var kr keyringFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&kr); err != nil {
		return false, invalid(env, "must be strict JSON v1 without unknown, duplicate or null fields")
	}
	if kr.Version != crypto.KeyringVersion {
		return false, invalid(env, "version must be 1")
	}
	if len(kr.Keys) == 0 || len(kr.Keys) > crypto.MaxKeyringKeys {
		return false, invalid(env, "keys must contain 1..64 entries")
	}

	seenIDs := make(map[string]bool, len(kr.Keys))
	entriesByPurpose := make(map[string]int)
	primaryByPurpose := make(map[string]int)
	for _, k := range kr.Keys {
		if !keyIDPattern.MatchString(k.ID) || seenIDs[k.ID] {
			return false, invalid(env, "each key must have a unique valid id")
		}
		seenIDs[k.ID] = true

		switch k.Purpose {
		case crypto.PurposeEnvelope, crypto.PurposeAuditAnchor, crypto.PurposeCursor:
		default:
			return false, invalid(env, "unknown key purpose")
		}
		switch k.State {
		case crypto.KeyStatePrimary, crypto.KeyStateSecondary, crypto.KeyStateRetired:
		default:
			return false, invalid(env, "unknown key state")
		}

		// 公开构建仅支持标准算法；未知/私有算法 fail-closed（ADR 0025）。
		switch {
		case k.Purpose == crypto.PurposeEnvelope && k.Alg == crypto.AlgAES256GCM,
			(k.Purpose == crypto.PurposeAuditAnchor || k.Purpose == crypto.PurposeCursor) && k.Alg == crypto.AlgHMACSHA256:
		default:
			return false, invalid(env, "unsupported algorithm for key purpose")
		}

		created, err := parseRFC3339UTC(k.CreatedAt)
		if err != nil {
			return false, invalid(env, "created_at must be an RFC3339 UTC timestamp")
		}
		if k.NotAfter != "" {
			notAfter, err := parseRFC3339UTC(k.NotAfter)
			if err != nil {
				return false, invalid(env, "not_after must be an RFC3339 UTC timestamp")
			}
			if !notAfter.After(created) {
				return false, invalid(env, "not_after must be later than created_at")
			}
		}

		entriesByPurpose[k.Purpose]++
		if k.State == crypto.KeyStateRetired {
			// 显式 "material":"" 也属于携带字段，必须拒绝（retired 禁止出现 material 字段）。
			if k.Material != nil {
				return false, invalid(env, "retired keys must not carry material")
			}
		} else {
			if k.Material == nil || *k.Material == "" {
				return false, invalid(env, "primary and secondary keys must carry material")
			}
			raw, err := base64.RawURLEncoding.DecodeString(*k.Material)
			if err != nil || len(raw) < crypto.MinKeyMaterialBytes || len(raw) > crypto.MaxKeyMaterialBytes || len(raw) != 32 {
				return false, invalid(env, "key material must be base64url without padding and 32 bytes for standard algorithms")
			}
		}
		if k.State == crypto.KeyStatePrimary {
			primaryByPurpose[k.Purpose]++
		}
	}
	for _, purpose := range []string{crypto.PurposeEnvelope, crypto.PurposeAuditAnchor, crypto.PurposeCursor} {
		if entriesByPurpose[purpose] > 0 && primaryByPurpose[purpose] != 1 {
			return false, invalid(env, "each key purpose with entries must have exactly one primary key")
		}
	}
	return primaryByPurpose[crypto.PurposeCursor] == 1, nil
}

func parseRFC3339UTC(raw string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	if _, offset := t.Zone(); offset != 0 {
		return time.Time{}, errors.New("not UTC")
	}
	return t.UTC(), nil
}

// checkStrictJSON 拒绝重复字段、null 值与尾部多余内容。
func checkStrictJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing content")
	}
	return nil
}

func scanJSONValue(dec *json.Decoder) error {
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
		seen := make(map[string]bool)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok || seen[key] {
				return errors.New("duplicate field")
			}
			seen[key] = true
			if err := scanJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return errors.New("unexpected delimiter")
	}
}
