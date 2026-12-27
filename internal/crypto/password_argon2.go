package crypto

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id 口令哈希参数（安全基线 §3.1 锁定值）。
const (
	Argon2idMemoryKiB  uint32 = 65536
	Argon2idTime       uint32 = 3
	Argon2idThreads    uint8  = 4
	Argon2idSaltLength        = 16
	Argon2idKeyLength  uint32 = 32
	argon2idPHCVersion        = 19

	// 验证时接受的上限：防止被篡改/异常 PHC 参数触发内存与 CPU 放大。
	maxArgon2idMemoryKiB  = 1 << 20 // 1 GiB
	maxArgon2idTime       = 16
	maxArgon2idThreads    = 64
	maxArgon2idPHCLength  = 512
	argon2idPHCAlgName    = "argon2id"
	argon2idPHCVersionTag = "v=19"
)

// argon2idHasher 是标准 provider 的 Argon2id 口令哈希实现。
// 持久化格式固定为 PHC 字符串：
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt_b64>$<hash_b64>
//
// 其中 salt/hash 使用无填充标准 base64（base64.RawStdEncoding）。随机盐来自
// provider 的 CSPRNG；随机源失败 fail-closed。验证成功但参数低于当前默认值时
// 返回 needsRehash=true，由服务层在事务外重新哈希。
type argon2idHasher struct {
	provider Provider
}

var _ PasswordHasher = (*argon2idHasher)(nil)

// ID 返回算法标识。
func (h *argon2idHasher) ID() string { return AlgArgon2id }

// Hash 使用锁定的 Argon2id 参数哈希口令并返回 PHC 字符串。
func (h *argon2idHasher) Hash(password []byte) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	salt, err := h.provider.RandomBytes(Argon2idSaltLength)
	if err != nil {
		return "", fmt.Errorf("%w", ErrRandomFailed)
	}
	if len(salt) != Argon2idSaltLength || allZero(salt) {
		return "", ErrRandomFailed
	}
	key := argon2.IDKey(password, salt, Argon2idTime, Argon2idMemoryKiB, Argon2idThreads, Argon2idKeyLength)
	encoded := formatArgon2idPHC(Argon2idMemoryKiB, Argon2idTime, Argon2idThreads, salt, key)
	clear(key)
	return encoded, nil
}

// Verify 严格解析 PHC 字符串并验证口令。错误、未知参数与非法编码一律失败（fail-closed）；
// 口令不匹配返回 ok=false 且 err=nil。参数低于当前默认值时返回 needsRehash=true。
func (h *argon2idHasher) Verify(password []byte, encoded string) (ok bool, needsRehash bool, err error) {
	if len(password) > MaxPasswordBytes {
		return false, false, ErrPasswordTooLong
	}
	params, salt, want, err := parseArgon2idPHC(encoded)
	if err != nil {
		return false, false, err
	}
	key := argon2.IDKey(password, salt, params.time, params.memory, params.threads, uint32(len(want)))
	matched := subtle.ConstantTimeCompare(key, want) == 1
	clear(key)
	if !matched {
		return false, false, nil
	}
	needsRehash = params.memory < Argon2idMemoryKiB ||
		params.time < Argon2idTime ||
		params.threads < Argon2idThreads
	return true, needsRehash, nil
}

type argon2idParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

func formatArgon2idPHC(memory, timeCost uint32, threads uint8, salt, hash []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2idPHCVersion, memory, timeCost, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash))
}

func parseArgon2idPHC(encoded string) (argon2idParams, []byte, []byte, error) {
	if encoded == "" || len(encoded) > maxArgon2idPHCLength {
		return argon2idParams{}, nil, nil, ErrPasswordHashInvalid
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != argon2idPHCAlgName || parts[2] != argon2idPHCVersionTag {
		return argon2idParams{}, nil, nil, ErrPasswordHashInvalid
	}
	params, err := parseArgon2idParams(parts[3])
	if err != nil {
		return argon2idParams{}, nil, nil, err
	}
	salt, err := decodeArgon2Base64(parts[4])
	if err != nil {
		return argon2idParams{}, nil, nil, err
	}
	hash, err := decodeArgon2Base64(parts[5])
	if err != nil {
		return argon2idParams{}, nil, nil, err
	}
	// 安全基线锁定盐 16 字节与输出 32 字节；长度不符一律按非法 PHC fail-closed。
	if len(salt) != Argon2idSaltLength || len(hash) != int(Argon2idKeyLength) {
		return argon2idParams{}, nil, nil, ErrPasswordHashInvalid
	}
	return params, salt, hash, nil
}

func parseArgon2idParams(raw string) (argon2idParams, error) {
	parts := strings.Split(raw, ",")
	if len(parts) != 3 {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	memory, err := parseCanonicalUint(strings.TrimPrefix(parts[0], "m="), 32)
	if err != nil || !strings.HasPrefix(parts[0], "m=") {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	timeCost, err := parseCanonicalUint(strings.TrimPrefix(parts[1], "t="), 32)
	if err != nil || !strings.HasPrefix(parts[1], "t=") {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	threads, err := parseCanonicalUint(strings.TrimPrefix(parts[2], "p="), 8)
	if err != nil || !strings.HasPrefix(parts[2], "p=") {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	if memory < 8 || memory > maxArgon2idMemoryKiB {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	if timeCost < 1 || timeCost > maxArgon2idTime {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	if threads < 1 || threads > maxArgon2idThreads {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	if uint64(memory) < 8*uint64(threads) {
		return argon2idParams{}, ErrPasswordHashInvalid
	}
	return argon2idParams{memory: uint32(memory), time: uint32(timeCost), threads: uint8(threads)}, nil
}

func parseCanonicalUint(raw string, bitSize int) (uint64, error) {
	if raw == "" {
		return 0, ErrPasswordHashInvalid
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, ErrPasswordHashInvalid
		}
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, ErrPasswordHashInvalid
	}
	v, err := strconv.ParseUint(raw, 10, bitSize)
	if err != nil {
		return 0, ErrPasswordHashInvalid
	}
	return v, nil
}

func decodeArgon2Base64(raw string) ([]byte, error) {
	if raw == "" || strings.ContainsAny(raw, "= \t\r\n") {
		return nil, ErrPasswordHashInvalid
	}
	out, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, ErrPasswordHashInvalid
	}
	if base64.RawStdEncoding.EncodeToString(out) != raw {
		return nil, ErrPasswordHashInvalid
	}
	return out, nil
}
