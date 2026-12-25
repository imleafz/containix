package config

import (
	"errors"
	"strings"

	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/opsbaseline"
)

// validateKeyringFile 对 CONTAINIX_KEYRING_FILE 复用 internal/crypto 的只读
// 加载校验（#41 单一路径，避免配置与运行期分裂）；返回值表示是否存在 cursor
// 用途的 primary 密钥。
func validateKeyringFile(path string) (bool, error) {
	env := opsbaseline.EnvKeyringFile
	provider, err := crypto.NewDefaultProvider()
	if err != nil {
		return false, invalid(env, "crypto provider unavailable")
	}
	kr, err := crypto.NewFileKeyringLoader(provider).LoadKeyring(path)
	if err != nil {
		return false, invalid(env, keyringValidationRule(err))
	}
	hasCursorPrimary := false
	for _, key := range kr.Keys {
		if key.Purpose == crypto.PurposeCursor && key.State == crypto.KeyStatePrimary {
			hasCursorPrimary = true
			break
		}
	}
	return hasCursorPrimary, nil
}

// keyringValidationRule 将加载错误映射为不含文件内容/材料的规则文本。
func keyringValidationRule(err error) string {
	switch {
	case errors.Is(err, crypto.ErrUnsupportedAlgorithm):
		return "unsupported algorithm for key purpose"
	case errors.Is(err, crypto.ErrKeyringMissing):
		return "must be configured"
	case errors.Is(err, crypto.ErrKeyringInvalid):
		rule := strings.TrimPrefix(err.Error(), crypto.ErrKeyringInvalid.Error())
		rule = strings.TrimPrefix(rule, ": ")
		if rule == "" {
			return "keyring is invalid"
		}
		return rule
	default:
		return "keyring is invalid"
	}
}
