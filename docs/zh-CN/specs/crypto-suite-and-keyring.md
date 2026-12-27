# 密码套件、私有装配与密钥环规格（草案）

[English](../../en/specs/crypto-suite-and-keyring.md)

> 状态：**草案，待评审**（issue #37；#41 已按本文实现标准密码套件、v1 信封、密钥环加载与重加密引擎并补齐测试，但规格与 ADR 仍待负责人评审/确认）。决策与备选方案见 [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)。
>
> 关系：数据模型与 `*_encrypted` 列见[数据模型](../data-model.md)；安全基线见[认证、授权与安全基线](./security-baseline.md)；配置与密钥环备份/镜像约束见[部署、可观测性与外挂工具基线](./deployment-observability-baseline.md)（ADR 0023/0024）；审计锚点见 [ADR 0013](../adr/0013-audit-hash-chain.md)；产品范围见[产品规格](../spec.md)。
>
> 当前已落地部分：#37 契约常量/错误/检查门禁（`tools/cryptocheck`、`mise run crypto-check`、`mise run build`/Dockerfile 与 CI 接入）保持；#41 已落地标准 provider（AES-256-GCM、HMAC-SHA256、SHA-256、HKDF-SHA256；Go 1.27 标准库 `crypto/hkdf`，无新增外部依赖）、v1 信封严格解析/加解密/AAD/上下文/上限与错误语义、`SignMAC/VerifyMAC`、密钥环严格加载校验与只读状态迁移辅助（`FileKeyringLoader`、`ValidateKeyring`、`GenerateKeyringKey`/`ActivateKeyringKey`/`RetireKeyringKey`，不写文件）、`NewCryptoSuite`/`NewDefaultSuite`、重加密引擎 `EnvelopeRotator`（`RotationBackend`）与 `internal/store` 双方言适配（`NewRotator`/`StoreRotationBackend`），以及在 `internal/config` 复用同一密钥环 loader 与 `internal/app` 启动构造标准套件/日志摘要。#49 已落地 Argon2id 口令哈希（标准 provider 注册 `argon2id` 能力，锁定 `golang.org/x/crypto v0.62.0` 的 `argon2/IDKey` 与安全基线参数；`PasswordHasher("argon2id")` 可用，PHC 严格解析/重哈希/错误 fail-closed）；`ed25519` 保留未启用；私有 provider/私有构建流水线、业务 `*_encrypted` 服务层接入（#51/#66/#76/#77/#107/#118/#125/#126/#132/#133/#136/#137）、审计锚点不重签与轮换运维入口（#133/#155）尚未落地。未完成项不得声称已验收。

## 1. 范围与术语

- **CryptoSuite**：应用代码依赖的装配后密码门面，负责 v1 信封加解密、密钥环 MAC（审计锚点/游标）、随机源以及按需的哈希/HMAC/KDF/口令哈希/签名能力。
- **Provider**：算法原语提供者，只提供原语构造与运算；标准公开构建实现 `standard`，私有构建通过私有叠加层提供国密/私有算法 provider（可组合标准算法以兼容历史数据）。
- **标准构建（公开构建）**：公开仓库默认 `go build ./...`、`mise run build`、公开 release 镜像构建；使用标准密码（AES-256-GCM、HMAC-SHA256、SHA-256、HKDF-SHA256、Argon2id 等），**不得包含国密或任何私有密码实现**。
- **私有构建**：在公开 release commit 之上通过 `containix_private_crypto` 构建标签叠加私有代码/私有模块依赖的构建；不出自公开仓库，不进公开镜像/SBOM。
- **信封（Envelope）**：`*_encrypted` 列（以及 `stacks.git_auth` 兼容只读列）保存的严格 JSON 字符串，字段与 AAD 固定为本文 §3.2。
- **密钥环（Keyring）**：`CONTAINIX_KEYRING_FILE` 指向的只读 JSON v1 文件，包含多 `key_id` 条目（主用/次用/退役）与用途/算法/材料，见 §3.3。
- **上下文绑定（Context）**：调用方提供的稳定记录/字段标识，参与 AEAD 关联数据（AAD），防止信封跨行/跨列替换，见 §3.2。
- 不改变 schema：不新增表/列，`*_encrypted` 列保持 `TEXT` 并存储 v1 信封 JSON。

## 2. 能力边界

CryptoSuite 的能力按显式算法标识暴露；每个持久化消费点必须选择固定算法或从自描述元数据（信封 `alg`、密钥环条目 `alg`、PHC 哈希前缀）解析算法。**不得因私有 provider 存在而静默改变持久化格式或协议必需算法**；格式/算法切换须更新 ADR/规格并按需要提供版本化迁移或兼容读取。

| 能力 | 标准 profile 算法 | 接口/原语 | 使用边界与持久化约束 |
| --- | --- | --- | --- |
| AEAD | `aes-256-gcm`（AES-256-GCM，96 位随机 nonce、128 位标签） | `Provider.NewAEAD`、`CryptoSuite.Encrypt/Decrypt` | 仅用于 v1 信封（`*_encrypted` 列）；写路径只选 `envelope` 用途主用密钥，读路径按信封 `key_id` 选择主用/次用密钥；不得用于口令存储或协议 TLS。 |
| 随机源 | `crypto/rand`（标准库 CSPRNG） | `Provider.RandomBytes`、`CryptoSuite.RandomBytes` | 令牌（`cnxs_`/`cnx_`/`cnxc_`/`cnxn_`/`cnxe_`/`cnxt_`/`cnxo_`）、信封 nonce、盐、密钥材料与一次性挑战。失败必须返回错误（fail-closed），禁止回退 `math/rand`、时间种子或零值；禁止复用/缓存 nonce。 |
| 哈希 | `sha256` | `CryptoSuite.Hash` | `token_hash`/`code_hash`/`state_hash`/`relay_state_hash` 等 64 字符小写十六进制与审计行哈希在 v0.1 标准 profile 固定为 SHA-256；私有 profile 若改变持久化哈希格式必须先立 ADR 并解决存量兼容，不得静默切换。 |
| HMAC | `hmac-sha256` | `Provider.NewHMAC`、`CryptoSuite.HMAC`、`CryptoSuite.SignMAC/VerifyMAC` | 审计锚点（`audit_anchor` 用途）与游标签名（`cursor` 用途）使用密钥环条目及其 `alg`；其他按记录 HMAC（如 Webhook HMAC）使用显式算法与解密后的通道密钥。标准 profile 为 HMAC-SHA256；验证使用常量时间比较。 |
| KDF | `hkdf-sha256` | `CryptoSuite.DeriveKey` | 仅用于从主密钥/秘密派生带用途和长度的子密钥/密钥材料；不得用于口令哈希（口令必须使用口令哈希能力）。输出长度 1..64 字节，派生结果不得落库或写日志。 |
| 口令哈希 | `argon2id`（PHC 字符串） | `PasswordHasher`（`CryptoSuite.PasswordHasher`） | 参数锁定见安全基线 §3.1（`m=65536` KiB、`t=3`、`p=4`、盐 16 字节、输出 32 字节），由 #49 接入 `golang.org/x/crypto v0.62.0` 的 `argon2/IDKey` 并生成/严格解析 PHC 字符串；`password_hash` 必须以 PHC 字符串携带算法与参数，验证按 PHC 算法分发，参数低于策略时在事务外重哈希，未知算法/非法 PHC 一律失败（fail-closed）。私有 profile 如注册额外 PHC 算法需独立 ADR/规格并保持不低于现行安全参数。 |
| 签名 | `ed25519`（保留可选，标准 profile 当前不用于认证） | `CryptoSuite.Sign/Verify` | 仅用于未来明确需要的签名制品（如导出清单/来源证明）；v0.1 的会话/令牌/CSRF/TOTP/审计锚点不使用非对称签名。未实现或未注册算法返回 `ErrCapabilityUnsupported`/`ErrUnsupportedAlgorithm`，绝不回退其他算法；私有 profile 可注册 SM2。 |

协议/平台固定算法不因 CryptoSuite 替换：TLS 套件继续按 Go `crypto/tls` 安全默认（ADR 0023）；TOTP 固定 HMAC-SHA1（RFC 6238，安全基线 §3.2）；OIDC `id_token`/SAML 验签按各协议规范；口令会话/API Key/节点凭据的令牌格式与哈希格式按安全基线固定。

## 3. 契约、信封、密钥环与错误语义

可执行最小骨架位于 `internal/crypto`（`contract.go`、`errors.go`、`provider_standard.go`、`default_provider_wire.go`）；接口/常量若与实现需要调整，必须同步本文与 ADR 0025。

### 3.1 Go 接口契约

```go
type Provider interface {
    ID() string
    Algorithms() []Algorithm
    RandomBytes(n int) ([]byte, error)
    NewAEAD(alg string, key []byte) (cipher.AEAD, error)
    NewHMAC(alg string, key []byte) (hash.Hash, error)
    Hash(alg string, data []byte) ([]byte, error)
    DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error)
    PasswordHasher(alg string) (PasswordHasher, error)
    Sign(alg string, key, message []byte) ([]byte, error)
    Verify(alg string, publicKey, message, signature []byte) error
}

type CryptoSuite interface {
    ProviderID() string
    Encrypt(plaintext []byte, context string) (string, error) // 返回 v1 信封 JSON 字符串
    Decrypt(envelope, context string) ([]byte, error)
    SignMAC(purpose string, message []byte) (keyID string, mac []byte, err error)
    VerifyMAC(purpose, keyID string, message, mac []byte) error
    RandomBytes(n int) ([]byte, error)
    Hash(alg string, data []byte) ([]byte, error)
    HMAC(alg string, key, message []byte) ([]byte, error)
    DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error)
    PasswordHasher(alg string) (PasswordHasher, error)
    Sign(alg string, key, message []byte) ([]byte, error)
    Verify(alg string, publicKey, message, signature []byte) error
}

type PasswordHasher interface {
    ID() string
    Hash(password []byte) (encoded string, err error)
    Verify(password []byte, encoded string) (ok bool, needsRehash bool, err error)
}

type KeyringLoader interface {
    LoadKeyring(path string) (*Keyring, error)
}

type Rotator interface {
    Rotate(ctx context.Context, opts RotateOptions) (RotateReport, error)
}
```

- `Encrypt` 不接受调用方传入 nonce、算法或 key_id：固定使用 `envelope` 用途主用密钥、其注册 `alg` 与 `Provider.RandomBytes` 生成的 12 字节随机 nonce（标准 GCM）。调用方只能控制明文与上下文。
- `SignMAC(purpose, message)` 使用 `purpose` 用途主用密钥返回 `key_id` 与 HMAC；HMAC 输入必须包含 `key_id`（按 ADR 0013），标准规范编码为 `key_id || 0x00 || message`（`key_id` 为 ASCII 字节），验证方按同一编码验证主用/次用密钥；`VerifyMAC` 对未知、退役、用途不匹配或 MAC 不等返回错误。
- 上下文与信封格式处理在共享的 CryptoSuite 实现中完成，私有 provider 只提供 AEAD 原语，避免私有构建偏离 v1 信封/AAD/限制。
- `Rotate` 的批次大小默认 100、上限 1000；`DryRun` 只统计不写；`FailFast` 为 true 时遇到首个错误停止，否则逐行记录失败并继续；返回 `Failed>0` 时 `Rotate` 返回错误；报告只含计数与 `key_id`。
- 实现与扩展接缝（#41）：`NewDefaultProvider`/`NewStandardProvider` 提供标准 provider；`NewCryptoSuite(provider, keyring)` 与 `NewDefaultSuite(path)` 装配套件；`FileKeyringLoader` 实现 `KeyringLoader`；`GenerateKeyringKey`/`ActivateKeyringKey`/`RetireKeyringKey` 只返回修改后的密钥环副本（不覆盖或写文件，运维负责两阶段分发与重启）；`EnvelopeRotator`/`NewEnvelopeRotator` 实现 `Rotator`，`EncryptedColumns`/`WritableEncryptedColumns` 固定 §3.2 列映射（默认跳过只读 `stacks.git_auth`）；`internal/store.NewRotator` 与 `StoreRotationBackend` 在 `store.DB` 上提供单行事务读取+CAS 更新。`Rotate` 默认重试 3 次（首次尝试外最多 3 次重试）；`RemainingByKey` 统计实际（DryRun 时估算）仍引用非主用 key_id 的行数，成功行可显式归零，无法解析的信封不虚构 key_id；`Failed>0` 返回 `*RotationError`（`Failures` 含表/列/主键/错误分类，不含明文/密文/密钥；`Unwrap() []error` 支持 `errors.Is`）；致命密钥环错误（缺失/退役/不支持算法/过期等）立即返回。审计锚点不重签、游标不重写，交由 #66/#133 与运维入口处理。

### 3.2 信封格式与上下文绑定（v1）

`*_encrypted` 列（及兼容只读 `stacks.git_auth`）保存如下严格 JSON 对象：

```json
{
  "v": 1,
  "alg": "aes-256-gcm",
  "key_id": "env-2026-12-a1b2",
  "nonce": "<base64url-no-padding 12 bytes>",
  "ciphertext": "<base64url-no-padding ciphertext||tag>",
  "context": "containix:v1:user_totp.secret_encrypted:user-uuid"
}
```

| 字段 | 类型/约束 | 说明 |
| --- | --- | --- |
| `v` | 整数，必须等于 `1` | 信封格式版本；缺失、类型错误或未知版本（如 2）拒绝（`ErrEnvelopeVersionUnsupported`），不尝试降级解析。 |
| `alg` | ASCII 标识，1..32 字节，`^[a-z0-9][a-z0-9._-]{0,31}$` | 注册的 AEAD 算法标识；标准 profile 为 `aes-256-gcm`。未知/与密钥条目不一致拒绝。 |
| `key_id` | ASCII 标识，1..64 字节，`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` | 密钥环 `envelope` 用途条目的 id；未知/退役/算法不匹配拒绝。 |
| `nonce` | base64url 无填充（`base64.RawURLEncoding`），标准 GCM 恰好 12 字节 | 每条加密随机生成；不得全零/重复；长度不符拒绝。 |
| `ciphertext` | base64url 无填充，非空，标准 GCM 为密文后接 16 字节标签，至少 16 字节 | 标准 GCM 密文长度 = 明文长度 + 16；超过上限拒绝。解密失败统一返回 `ErrDecryptFailed`，不区分标签/密文错误。 |
| `context` | UTF-8 ASCII，1..256 字节，规范格式见下 | 上下文绑定标签；与调用方期望上下文必须完全一致，否则返回 `ErrContextMismatch`，不进入 AEAD Open。 |

**AAD 规范编码**：`AAD = "containix-envelope-v1" || 0x00 || "1" || 0x00 || alg || 0x00 || key_id || 0x00 || context`（字段均为 ASCII 且不含 NUL；版本为十进制文本）。AEAD 的 nonce 使用信封 `nonce` 原始字节，明文为原始字节，附加数据为上述 AAD。加密/解密实现对信封头字段（`v`/`alg`/`key_id`）的篡改必须导致认证失败；`context` 字段与期望上下文不匹配在 Open 前直接拒绝。

**上下文规范格式**：`containix:v1:<table>.<column>:<record-key>`，其中 `table`/`column` 为小写蛇形标识，`<record-key>` 为稳定主键值（UUID/ID，字符集 `[A-Za-z0-9_.:@-]`，≤128 字节；总长 ≤256 字节）。每条加密列固定映射如下（不得省略或跨行复用）：

| 表.列 | 上下文 `<record-key>` | 说明/承接 |
| --- | --- | --- |
| `user_totp.secret_encrypted` | `user_id` | TOTP secret（20 字节随机）；#51/#41 |
| `environments.kubeconfig_encrypted` | `env_id` | 仅内联 `*-data` 的 kubeconfig；#71/#107 |
| `environment_enrollment.secret_encrypted` | `env_id` | 环境入网/join secret（`cnxe_`）；#77 |
| `identity_providers.secret_encrypted` | `identity_providers.id` | OIDC/LDAP/SAML/SCIM 秘密；#125/#126/#127/#128/#129 |
| `audit_forwarders.secret_encrypted` | `audit_forwarders.id` | Webhook HMAC 密钥等；#132 |
| `notification_channels.secret_encrypted` | `notification_channels.id` | SMTP/Webhook/Resend 凭据；#136/#137/#138 |
| `helm_repos.secret_encrypted` | `helm_repos.id` | 仓库凭据；#118/#119 |
| `oidc_auth_states.code_verifier_encrypted` | `oidc_auth_states.id` | PKCE verifier；#126 |
| `stacks.git_auth` | `stacks.id` | **兼容只读列**：仅允许解密已存在信封，新写路径按矩阵拒绝（422 `GIT_SOURCE_DEFERRED`），不得新增明文或新信封。 |

- **严格解析**：单个 UTF-8 JSON 对象，禁止未知字段、重复字段、缺失字段、`null`、尾部多余字节或多余空白外的非 JSON 内容；序列化输出为紧凑规范 JSON（固定字段顺序 `v,alg,key_id,nonce,ciphertext,context`，无额外空格）；解析器接受合法 JSON 空白但拒绝上述不规范。`ErrEnvelopeInvalid` 用于格式错误，`ErrEnvelopeTooLarge` 用于超过上限。
- **大小上限**：明文 ≤ 512 KiB（`MaxPlaintextBytes=524288`）；序列化信封 ≤ 1 MiB（`MaxEnvelopeBytes=1048576`）；context ≤ 256 字节；key_id ≤ 64 字节；alg ≤ 32 字节；nonce/密文按算法校验；超限拒绝且不截断。
- **解密顺序**：检查信封大小/严格解析 → 校验版本与字段上限 → 校验上下文与期望上下文一致 → 解析随机数生成器/算法注册 → 按 `key_id` 查找密钥环条目并校验用途为 `envelope`、状态为主用/次用、算法等于 `alg` → 用 `Provider.NewAEAD(alg, key)` 构造 AEAD → `Open` 并检查明文上限 → 返回明文。任何一步失败立即返回对应错误，不尝试其他密钥/算法/明文回退。
- **加密顺序**：检查明文与 context 合法/上限 → 取 `envelope` 主用密钥（不存在/过期/非主用失败）→ 生成 nonce 并确认随机源成功 → 构造 AAD 并 Seal → 组 JSON → 检查信封上限 → 返回字符串。失败绝不返回部分密文或明文。

### 3.3 密钥环格式与加载

`CONTAINIX_KEYRING_FILE` 指向只读 JSON 文件（建议 0400/0600 或 K8s Secret 0444；由 #38 读取路径并调用加载器）：

```json
{
  "version": 1,
  "keys": [
    {
      "id": "env-2026-12-a1b2",
      "purpose": "envelope",
      "alg": "aes-256-gcm",
      "state": "primary",
      "material": "<base64url-no-padding 32 bytes>",
      "created_at": "2026-12-25T00:00:00Z"
    },
    {
      "id": "audit-2026-12-9c3d",
      "purpose": "audit_anchor",
      "alg": "hmac-sha256",
      "state": "primary",
      "material": "<base64url-no-padding 32 bytes>",
      "created_at": "2026-12-25T00:00:00Z"
    }
  ]
}
```

| 字段 | 约束 | 说明 |
| --- | --- | --- |
| 文件 | 普通可读文件，≤ 256 KiB（`MaxKeyringFileBytes`）；最多 64 个密钥条目（`MaxKeyringKeys`）；严格 JSON v1；错误不回显文件内容/材料 | 仅来自 `CONTAINIX_KEYRING_FILE`；不提供密钥材料环境变量、命令行参数或运行期热加载。 |
| `version` | 整数，必须为 `1` | 未来版本增量升级；未知版本启动失败。 |
| `keys` | 非空数组；`id` 全局唯一 | 每个用途至少有一个条目时必须有且仅有一个 `state=primary`。 |
| `id` | ASCII，1..64 字节，`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` | 全局唯一（跨用途）；信封/锚点引用该标识。 |
| `purpose` | 枚举 `envelope` / `audit_anchor` / `cursor` | 未知用途启动失败；`envelope` 要求 AEAD 算法；`audit_anchor`/`cursor` 要求 HMAC 算法。 |
| `alg` | provider 注册且匹配用途的算法标识；1..32 字节 | 标准 profile：`envelope` 用 `aes-256-gcm`，`audit_anchor`/`cursor` 用 `hmac-sha256`。当前 provider 不支持任一密钥算法时**启动失败**（`ErrUnsupportedAlgorithm`），不得忽略该条目。 |
| `state` | `primary`（主用）/`secondary`（次用）/`retired`（退役） | `primary`：唯一可写（加密/新锚点/新 MAC），受 `not_after` 约束；`secondary`：仅解密/验签历史数据；`retired`：禁止任何使用（加密/解密/验签均失败），不得携带 `material`。 |
| `material` | base64url 无填充原始字节；`primary`/`secondary` 必填，`retired` 禁止出现 | 标准 `aes-256-gcm` 恰好 32 字节；`hmac-sha256` 恰好 32 字节；私有算法长度由私有 provider 规格定义（必须在 16..64 字节范围内）。材料不得出现在日志/错误/接口。 |
| `created_at` | RFC3339 UTC 时间戳，必填 | 运维审计元数据；`not_after` 若存在必须晚于 `created_at`。 |
| `not_after` | 可选 RFC3339 UTC 时间戳 | 超过该时间后该密钥禁止新写入/新签名（`ErrKeyExpired`）；仍可解密/验证历史数据（若为 primary/secondary），直到轮换完成。 |

**加载/启动校验**：

- 路径为空（未配置密钥环）：仅允许无任何 HA/多进程信号的单进程形态；信封加密/新 HMAC 写操作返回 `ErrKeyringMissing`（绝不回退明文）；审计锚点 `enabled=false`；单进程游标签名允许进程内临时密钥（重启后旧游标 `400 INVALID_CURSOR`）。
- 路径非空：文件缺失、不可读、超限、非法 JSON、重复/未知字段、重复 `id`、未知用途/状态/算法、材料长度/编码错误、某用途多个或无 `primary`、`retired` 携带材料、provider 不支持任一算法，均**启动失败且不监听**（fail-closed），错误只含变量名/路径/规则或 key_id（非秘密）。
- 存在任一 HA/多进程信号（`CONTAINIX_HA_ENABLED=true`、`INTERNAL_URL`/`INTERNAL_TOKEN` 非空或 `ROLE=api|worker`）时，密钥环必填且必须含 `cursor` 用途主用密钥（共享游标签名密钥，见部署基线 §3.2.5）；缺失/非法启动 fail-closed。
- `audit_anchor` 用途可选：不存在则审计锚点 `enabled=false`；存在则必须合法并可被 provider 支持。`envelope` 用途缺失不阻止启动但所有信封写入 fail-closed。
- 运行期不热加载密钥环；轮换通过两阶段滚动重启完成（§6）。启动日志只允许输出 provider id/算法列表/密钥状态摘要（key_id、用途、状态，不含材料）。

### 3.4 错误语义、常量时间与无隐式回退

- 稳定哨兵错误定义在 `internal/crypto/errors.go`：`ErrProviderUnavailable`、`ErrCapabilityUnsupported`、`ErrUnsupportedAlgorithm`、`ErrKeyringMissing`、`ErrKeyringInvalid`、`ErrKeyNotFound`、`ErrKeyRetired`、`ErrKeyNotPrimary`、`ErrKeyAlgorithmMismatch`、`ErrKeyExpired`、`ErrEnvelopeInvalid`、`ErrEnvelopeVersionUnsupported`、`ErrEnvelopeTooLarge`、`ErrPlaintextTooLarge`、`ErrContextInvalid`、`ErrContextMismatch`、`ErrDecryptFailed`、`ErrRandomFailed`、`ErrMACInvalid`、`ErrRetiredData`。调用方用 `errors.Is` 分类；错误文本**不得**包含密钥材料、明文、nonce、密文、配置值或完整密钥环内容。
- **常量时间**：MAC 比较使用 `hmac.Equal`/`subtle.ConstantTimeCompare`，AEAD 解密使用标准/私有 AEAD 的认证解密，口令校验使用实现提供的常量时间比较，上下文/敏感比较避免提前返回；认证失败统一为 `ErrDecryptFailed`/`ErrMACInvalid`，不提供填充/标签 oracle。
- **无隐式回退（fail-closed）**：未知 `alg` 不尝试其他算法；未知 `key_id` 不尝试其他密钥；`retired` 密钥拒绝；`primary` 缺失/过期拒绝新写；解密失败不返回空值/明文；provider 初始化失败不回退标准 provider（私有构建中标准算法只是组合 provider 的显式注册项，不是失败回退）；密钥环缺失不写明文；未知版本/字段不尽力解析；没有通过环境变量/HTTP 参数切换 provider 或算法的开关。写入失败必须整体失败（不写残缺信封）；读取失败记录内部错误分类/表列/key_id，不泄露秘密。
- 业务层（#38/#41/#49/#51 等）不得直接导入第三方密码库绕过 CryptoSuite；标准 provider 是唯一标准算法入口，私有 provider 仅经私有叠加层注册。

## 4. 默认构建与标准密码 profile

- 公开仓库默认构建（`go build ./...`、`mise run build`、CI `go` job、公开 release 镜像）只依赖标准 provider；标准算法注册：`aes-256-gcm`（AES-256-GCM，`crypto/aes.NewCipher(32 bytes)` + `crypto/cipher.NewGCM`，12 字节随机 nonce、16 字节标签，参考 NIST SP 800-38D）；`hmac-sha256`（`crypto/hmac` + `crypto/sha256`，32 字节密钥）；`sha256`；`hkdf-sha256`（Go 1.27 标准库 `crypto/hkdf`，#41 已核对）；`argon2id`（#49 已接入 `golang.org/x/crypto v0.62.0` 的 `argon2/IDKey`，参数锁定安全基线）；`ed25519` 仅为保留能力（未实现时返回 `ErrCapabilityUnsupported`）。
- AES-256-GCM 使用随机 96 位 nonce 时同一密钥全生命周期最多 2^32 次加密（NIST SP 800-38D §8.3；OWASP 密钥管理指南同限）；运维必须按使用量/时间（`not_after`）轮换并在达到上限前切换主用密钥。应用不持久化跨副本使用计数，故必须通过保守轮换周期（建议默认不超过 90 天及任何高写入量阈值提前轮换；具体 cryptoperiod 由部署/评审确认）和 `not_after` 控制；不得重复使用 nonce。
- 信封/密钥环契约、限制、错误与检查工具属于公开仓库；**公开仓库不得包含 SM2/SM3/SM4/SM9/ZUC 实现、国密库依赖、国密汇编或私有模块路径**。`CGO_ENABLED=0` 与 `unsafe` 禁用规则继续适用。
- 标准实现已由 #41 落地（Go 1.27 标准库，无新增外部依赖），#49 新增 `argon2id`：`NewDefaultProvider` 返回 `standard` provider，注册 `aes-256-gcm`/`hmac-sha256`/`sha256`/`hkdf-sha256`/`argon2id` 五项能力；`golang.org/x/crypto v0.62.0` 仅由标准 provider 的口令哈希实现使用，`ed25519` 保留返回 `ErrCapabilityUnsupported`。

## 5. 私有实现装配

### 5.1 机制（公开契约 + 私有叠加层 + 构建标签）

采用**同一模块路径的私有叠加层 + 私有 Go 模块依赖 + `containix_private_crypto` 构建标签**，不把私有代码或私有 import 放入公开仓库，也不使用 Go `plugin`：

1. **公开仓库**：
   - `internal/crypto` 定义契约、信封/密钥环格式、错误、常量与共享信封实现（#41）；
   - `internal/crypto/provider_standard.go` 使用 `//go:build !containix_private_crypto` 定义标准 `NewDefaultProvider()`（实现已由 #41 落地并委托共享的 `NewStandardProvider`，供私有叠加层显式组合标准算法）；
   - `internal/crypto/default_provider_wire.go` 无构建标签引用 `NewDefaultProvider`，使公开仓库在传入 `containix_private_crypto` 标签时因缺少该函数而**编译失败**；
   - 公开 `go.mod`/`go.sum` 不包含私有模块或任何国密库；公开仓库不包含正向 `containix_private_crypto` 文件。
2. **私有仓库/私有模块**（独立私有版本控制与发布流程，仅在内部流水线组合）：
   - 持有私有叠加目录，例如 `overlay/internal/crypto/provider_private.go`（`//go:build containix_private_crypto`，定义同名 `NewDefaultProvider()`）与 `overlay/internal/crypto/private/...`（国密 provider、已知答案向量测试、许可声明）；
   - 私有 provider 必须以**组合 provider**方式显式注册：至少包含 `standard` 的 AES-256-GCM/HMAC-SHA256 等实现（用于读取历史标准密文/验证历史锚点，直到轮换完成），再注册私有算法（如 SM4 认证加密、HMAC-SM3、SM3、SM2 等，具体算法 ID 与模式由私有规格定稿，不得冒用公开标准算法 ID）；未知/重复注册算法启动失败；
   - 私有依赖使用独立私有模块并在私有 go.mod/go.sum 固定版本；内部流水线在临时工作区检出公开 release 的不可变 commit，叠加私有文件并注入私有依赖（不修改公开仓库），以 `CGO_ENABLED=0`、`-trimpath -tags containix_private_crypto` 构建私有 `containix`/`containix-agent`；私有镜像/SBOM/发布说明必须包含私有模块、版本与第三方许可，不公开推送。
3. **私有构建校验与误用防护（fail-closed）**：
   - 构建期：私有流水线校验 `-tags=containix_private_crypto` 确实在二进制构建信息中（`go version -m`/`debug/buildinfo`）、私有模块依赖存在、公开源码未混入私有文件；公开仓库运行 `mise run crypto-check` 与二进制检查确保无私密/国密。
   - 启动期：加载密钥环时按当前 provider 校验所有密钥算法；**标准构建遇到包含私有/国密算法的密钥环必须启动失败**（`ErrUnsupportedAlgorithm`），不回退只使用标准密钥；私有部署密钥环以私有算法为主用信封/锚点算法，从配置上阻止“标准二进制误用于私有部署”。
   - 运行期：无环境变量/参数运行期切换 provider；没有隐式回退。启动日志可记录 provider id 与注册算法列表（不含密钥材料）供部署核对；`go version -m`/镜像溯源作为发布审计证据。
   - 编译期：公开仓库加 `containix_private_crypto` 标签在 `internal/crypto` 编译失败；私有叠加缺失该标签时若配置私有算法密钥环则启动失败；私有流水线必须断言标签与私有依赖，防“漏标签的标准构建”被当作私有发布。

### 5.2 依赖与许可边界

- 公开仓库：密码算法优先 Go 标准库；唯一外部密码依赖是 #49 已锁定并记录来源的 `golang.org/x/crypto v0.62.0`（`argon2/IDKey`，版本/来源见 ADR 0016 与 `go.mod`/`go.sum`）；禁止任何 SM 库、C 绑定（CGO 禁用）、Go `plugin`、`unsafe` 密码实现。
- 私有仓库：私有 SM 实现/依赖的许可证、版本、来源、已知答案向量与安全评审由私有流程保留并在私有 SBOM/NOTICE 声明；不得把私有代码、版权头、内部地址或私有模块路径带入公开仓库、公开文档示例、公开镜像或公开 SBOM。
- 公开二进制不得链接任何私有模块；公开 release SBOM 只包含公开模块与公开依赖；私有发行版必须独立生成含私有依赖的 SBOM 与许可声明（#156/#157 的私有流程另行处理；公开仓库仅覆盖公开构建检查）。

### 5.3 备选方案（已否决）

- Go `plugin` 动态加载：需要 CGO、平台受限、对工具链/依赖精确匹配、race detector 支持差、静态发布与只读镜像困难；否决。
- 运行时环境变量/配置开关选择国密实现：公开二进制必须包含国密代码才能切换，违反公开二进制不得包含国密实现的硬约束；否决。
- 公开仓库带构建标签文件并 import 私有模块：`go mod tidy`/模块图会在公开环境尝试解析私有依赖并泄露路径，且公开 `go build` 可能受标签影响；否决。
- 在公开仓库实现“占位 SM 算法”或复制私有代码：直接违反约束与许可边界；否决。
- 独立公开库 API + 外部私有模块自建全量 `main`：需要把当前 `internal` 组合根提升为稳定公开 API，扩大公开维护面；作为未来可选方案保留，当前采用私有叠加层。私有构建仍需从公开组合根注入 provider，不能绕过契约。

## 6. 密钥轮换、重加密与数据衔接

### 6.1 两阶段轮换流程（双读单写）

1. **生成新密钥**：在受控环境用经批准的 CSPRNG/工具生成 32 字节（标准算法）或私有算法规定长度材料，分配全局唯一 `id`（建议含用途与日期前缀，如 `env-2026-12-a1b2`），写入密钥环为 `state=secondary`（初始非主用），记录 `created_at`，可选 `not_after`。
2. **分发（阶段一）**：将含新 `secondary` 密钥的密钥环以只读挂载/滚动重启分发到**所有**副本（单进程停服窗口或滚动重启均可）；全部副本必须能在切换前解密新密钥加密的数据。未启用热加载，禁止跳过此阶段直接切换主用。
3. **提升主用（阶段二）**：将新密钥改为 `primary`、旧主用改为 `secondary`，再次滚动重启所有副本；此后所有新信封/HMAC 锚点/游标签名只用新主用。旧数据仍由旧 `secondary` 解密/验签（**双读**），新写入只用新主用（**单写**）。
4. **重加密（可选/按需）**：运行 `Rotator.Rotate` 将存量 `*_encrypted` 行重加密到新主用（§6.2）；审计锚点不重签；游标无需重写（旧游标由旧 secondary 验签，直到旧密钥退役或自然过期）。
5. **确认与退役**：`Rotator` 报告 `RemainingByKey[oldID]==0` 且审计锚点/游标不再需要旧密钥验证（等保留期/最大有效期）后，将旧密钥改为 `retired`（移除 `material`）并再次滚动重启；之后任何引用旧密钥的数据解密返回 `ErrKeyRetired`，运维需恢复旧密钥副本或重新轮换前先修复。销毁密钥材料前必须完成加密离线备份轮换（部署基线 §7.4）。
- 单进程开发可简化重启次数，但仍必须遵守“先 `secondary` 可读、再 `primary` 写入、最后退役”的语义，避免产生不可解密数据。
- 审计锚点（ADR 0013）：新锚点用 `audit_anchor` 主用密钥签名并记录 `key_id`；旧锚点保留原 `key_id`/MAC，不重签；保留旧密钥为 `secondary` 直至相关锚点/`prune` 标记超过保留期并完成备份或按审计保留策略销毁；未知/退役 `key_id` 验证失败，不判为通过。
- 游标签名（部署基线 §3.2.5）：HA/多进程要求共享 `cursor` 主用密钥；轮换同样两阶段。旧游标在旧密钥 `secondary` 期间仍可验证；旧密钥改为 `retired` 后旧游标签名验证失败并按部署基线返回 `400 INVALID_CURSOR`（客户端刷新快照）；单进程缺省进程内临时密钥重启即失效语义不变。
- 紧急轮换（密钥泄露）：立即新增新主用密钥并分发（两阶段仍尽量遵守；若已确认泄露，优先切换并接受短暂窗口内旧副本不可用/停写），重加密全部信封，退役并销毁泄露密钥；对由泄露对称 HMAC 密钥签名的历史审计锚点，只能标记信任受损（对称锚点无法区分伪造），需按事故流程与外部记录核对；备份中的旧密文仍可能被解密，需评估并重新加密/作废。

### 6.2 重加密语义（双读单写、并发与回滚）

- **重加密单元**：按表/列/行处理，仅重写 `Envelope.KeyID != primary.ID || Envelope.Alg != primary.Alg` 的行；已使用主用且算法匹配的行跳过并计数。
- **单行流程**：读取 `(pk, oldEnvelope)` → 严格解析并校验该行规范 context（表.列+主键）→ 旧密钥主/次用解密（失败则记录该行失败，不修改）→ 主用加密同一明文与同一 context → 条件更新 `UPDATE <table> SET <column>=? WHERE <pk>=? AND <column>=?`（以旧信封字符串做乐观并发比较）→ 影响行数 1 成功，0 表示并发修改/已被其他任务重加密，有限重试（默认 3 次）后计为失败/跳过，绝不用旧明文覆盖新值。
- **事务/批处理**：每行在单事务内完成读取-条件更新（SQLite 单进程锁；PostgreSQL 行条件更新），不在长事务中持有明文/密钥；`BatchSize` 限制每次扫描行数（默认 100，上限 1000），无全局锁；可由 `tasks` 租约/leader（#15）保证单实例执行，CAS 条件更新保证即使并发多实例也安全且幂等。
- **失败与回滚**：任何行失败不删除/破坏旧信封（原子条件更新未命中即保持原样），报告 `Failed` 与错误分类/表列/主键（不含明文/密文/密钥）；`FailFast` 停止后再次运行可续；`DryRun` 不写。已用新主用写入的数据不会因回滚密钥环而不可读：回滚主用只能把旧密钥重新设 `primary`、新密钥保留 `secondary`（不能移除曾写入的新密钥），必要时再次重加密；若旧密钥已泄露或退役不可回滚，必须继续完成新密钥流程。
- **指标/审计**：重加密任务不记录明文；可为每表/列/key_id 记录计数指标；重加密本身不写业务审计（除非产生配置变更审计由运维入口负责），密钥轮换/配置变更由部署层记录时间、操作者与审计引用（OWASP Key Management 建议）。
- **接口与实现（#41 已落地）**：`Rotator.Rotate(ctx, opts)`（见 §3.1）按 `WritableEncryptedColumns()`（8 个可写 `*_encrypted` 列，排除只读 `stacks.git_auth`）或调用方传入目标执行，报告 `Scanned/Rotated/Skipped/Failed/RemainingByKey`；`RemainingByKey` 只含 key_id→行数。keyset 分页（`pk > afterPK`）加每行独立事务内读取与 CAS 条件更新，冲突默认最多重试 3 次后计失败/跳过，重复执行幂等并可从上次中断处续跑；`DryRun` 不写但统计 `Rotated`（将重加密行）与 `RemainingByKey`（仍留在库中的非主用 key_id 行）；`Failed>0` 返回 `*RotationError`（`Failures` 仅含表/列/主键/错误分类，`Unwrap() []error` 支持 `errors.Is`）；遇到 `ErrKeyringMissing`/`ErrKeyRetired`/`ErrUnsupportedAlgorithm`（以及主用过期等致命错误）立即返回且不静默跳过；审计锚点不重签、游标不重写（交 #66/#133 与运维入口）。

### 6.3 与业务秘密字段及凭据的衔接

- `*_encrypted` 列全部走 v1 信封与规范 context（§3.2 表）：user_totp、environments、environment_enrollment、identity_providers、audit_forwarders、notification_channels、helm_repos、oidc_auth_states，以及兼容只读 `stacks.git_auth`（不新增写）。任何读取/列表接口只返回密文信封或元数据，明文仅在创建/轮换等授权响应返回一次（安全基线 §8.3、API 契约）；解密在 service 层内部完成，不向模板/handler 泄露密钥或信封细节。
- **服务端/Agent 凭据**：
  - 节点凭据 `cnxn_` 仅以 SHA-256 哈希（`node_credentials.token_hash`）与前缀落库，不加密、不落明文；轮换节点凭据仍按版本/哈希流程，不依赖 CryptoSuite 加密；生成随机令牌的随机源经 CryptoSuite 随机能力。
  - 环境入网/join secret `cnxe_` 存于 `environment_enrollment.secret_encrypted`（信封），明文仅创建/轮换响应返回一次；其 `secret_version` 轮换与信封密钥轮换独立。
  - Agent 端仅保存 `AGENT_CREDENTIAL_FILE`（0600，ADR 0022），不使用服务端密钥环，不在 Agent 本地做信封加密；Agent 默认构建同样不得包含国密/私有实现（`containix-agent` 二进制检查覆盖）。如未来 Agent 需要本地加密存储，另立 ADR/规格并复用同一 provider 接缝，当前不新增。
  - `notification_channels`/`identity_providers`/`audit_forwarders`/`helm_repos` 等 secret 字段全部为信封；`scan` 领域在 v0.1 数据模型中没有需加密的凭据列（Trivy 适配不向扫描器传注册表凭据）；若未来新增秘密列必须使用 `*_encrypted` 信封并登记 context，禁止明文列（`tools/schemacheck` 已拒绝禁止的明文秘密列）。
- **审计锚点**：`audit_anchors.key_id` 指向 `audit_anchor` 用途密钥；`mac` 由主用/HMAC 能力计算（HMAC 输入含 key_id，ADR 0013）；历史 key_id 保留为 `secondary` 以验签；未知/退役失败。签名密钥材料永不落库、不出现在日志/接口/审计行。
- **游标**：`cursor` 用途 HMAC 密钥用于部署基线规定的共享游标签名；HA/多进程必填，单进程可缺省临时密钥；轮换语义见 §6.1。

## 7. 默认构建 no-SM 产物检查

### 7.1 命令与接入

| 命令/位置 | 作用 |
| --- | --- |
| `mise run crypto-check`（等价 `go run ./tools/cryptocheck`） | 静态扫描公开仓库（模块图/源码 import/构建约束/构建配置）；纳入 `mise run verify` 与 CI `go` job。 |
| `mise run build` | 构建 `dist/containix` 与 `dist/containix-agent` 后运行 `go run ./tools/cryptocheck -binary dist/containix -binary dist/containix-agent`（静态+二进制检查）。 |
| `mise run verify` | 包含 `mise run crypto-check`；发布工作流 `release.yml` 在镜像构建前执行 `mise run verify`。 |
| `Dockerfile` 构建阶段 | 编译两个二进制后执行 `go run ./tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent`，失败阻断镜像构建。该阶段仅 COPY `go.mod`/`go.sum`/`cmd`/`internal`/`tools/cryptocheck` 与静态资源，无 `mise.toml`/`Dockerfile`/`.github/workflows`，因此必须使用 `-binary-only` 跳过仓库源码/配置检查；完整静态检查仍由 `mise run crypto-check`/CI 承担。 |
| `go build ./...`（人工/其他 CI） | 公开仓库无私有模块依赖与正向私有标签文件，默认构建自然不含私有/SM；由上述静态检查 + 二进制检查兜底。 |
| `go run ./tools/cryptocheck -binary-only -binary <path>` | 仅验证二进制产物（跳过仓库源码/配置检查）；未传 `-binary` 视为用法错误（退出码 2）。 |
| `-forbid-module <prefix>` / `-local-dev` | `-forbid-module` 可重复追加真实私有模块/包禁用前缀（真实私有路径不写入公开仓库/文档）；`-local-dev` 仅在 Git 确认 `crypto-gm/` 被 `.gitignore` 忽略且未被跟踪时允许跳过它（默认不跳过）。 |

### 7.2 检查规则

- **R1 模块图与 go.mod/go.sum**：模块路径必须为 `github.com/imleafz/containix`；`require`/`go.sum` 不得出现禁用模块前缀（按 Go 模块大小写转义 `!x`→`X` 反转义后比对，如 `github.com/!z!z!marquis/gm` 与原始大小写都能识别）；公开 `go.mod` 禁止任何 `replace` 指令；禁止根目录 `go.work` 与 `vendor/` 目录（防止本地路径/私有 overlay 依赖注入）。
- **R2 Go 源码 import**：用 `go/parser` 解析仓库内全部 `.go` 文件（含测试/工具、`crypto-gm/`、`dist/`、`bin/`、`.tmp/` 等存在文件，不依赖构建标签过滤）的 import；命中禁用模块/包前缀即失败；禁止 `import "C"`（CGO）、`plugin` 与 `unsafe`。
- **R3 构建约束**：解析 `//go:build` 约束；凡精确引用 `containix_private_crypto` 的文件（1）原始表达式文本中每个出现必须是否定形式 `!containix_private_crypto`（带括号/嵌套取反/析取/正向出现均拒绝），且（2）枚举其余所有标签赋值，私有标签为真时表达式恒假；仅允许 `!containix_private_crypto` 或顶层合取守卫（如 `linux && !containix_private_crypto`）。混合条件（如 `containix_private_crypto && amd64 && !arm64`）、析取（`!containix_private_crypto || linux`）与嵌套取反（`!(containix_private_crypto)`）均拒绝；旧式 `// +build` 含该标签也失败。文件头扫描读取完整文件（先去除 UTF-8 BOM、按字节分行且不设行长度上限、检查/避免静默截断，正确跳过跨行块注释与行注释，只识别 package 子句前的真实 `//go:build`/`// +build` 行注释，块注释内的 `package ` 或标签文本不会提前终止或误触发），避免超长首行、BOM 或块注释藏 `package` 绕过。
- **R4 构建配置**：只检查实际构建配置指令/命令行（`mise.toml` 的 `run` 行/数组与 `GOFLAGS`、`Dockerfile` 的 `RUN`/`ENV`/`ARG`/`COPY`/`ADD` 逻辑指令、工作流的 `run` 块与 `GOFLAGS` 行），忽略整行注释与行内注释；注释不能触发规则，也不能满足必需命令。`mise.toml` 必须设置 `CGO_ENABLED = "0"`；`Dockerfile` 必须 `ENV CGO_ENABLED=0` 且实际 `RUN` 调用 `tools/cryptocheck -binary-only`；`ci.yml` 的实际 `run` 命令必须包含 `mise run crypto-check` 与 `mise run build`；配置命令不得出现私有构建标签、私有模块占位/配置前缀、禁用模块前缀或 `-tags` 构建参数（含 `GOFLAGS=-tags=...` 等以 `=` 连接形式）。
- **R5 二进制 build info**：读取 `debug/buildinfo`（不依赖外部工具）：主模块路径必须匹配；所有依赖及替换模块不得命中禁用模块（同样支持大小写转义匹配）；构建设置 `CGO_ENABLED` 必须为 `0`；不得有任何 `-tags` 设置（公开二进制不得使用构建标签；含 `containix_private_crypto` 直接失败）。
- **R6 二进制字符串/符号**：原始字节扫描禁用模块路径（原始与 `!` 转义形式）与 `internal/crypto/private`；未剥离符号表时运行 `go tool nm` 扫描符号名中的禁用模块/私有路径。`go tool nm` 仅对“无符号表”输出（`no symbol section`/`no symbols`，如 `-ldflags "-s -w"` 剥离的 Linux ELF）跳过符号扫描且不算失败；其他执行/解析错误必须报告 `binary-symbol-check` 失败，不得静默跳过。
- **R7 目录扫描与本地开发例外**：默认扫描仓库内全部目录中的 `.go` 文件，只固定跳过 `.git/` 与 `node_modules/`；因此 `crypto-gm/`、`dist/`、`bin/`、`.tmp/` 中存在的 `.go` 文件默认都会检查，提交到这些目录的禁用 import 必须失败。`-local-dev` 仅在同时满足 Git 环境确认（位于 Git 工作树内）、`crypto-gm/` 下无任何已跟踪文件（`git ls-files` 为空）且 `git check-ignore` 确认其被忽略时，才跳过硬编码的顶层 `crypto-gm/`；否则（含非 Git 目录、未忽略、强制跟踪）照常扫描。`vendor/` 存在本身即失败。

### 7.3 禁用清单与固定名称

- 私有构建标签：`containix_private_crypto`。
- 保留私有模块占位前缀（RFC 2606 `.invalid` 不可路由标识符，非真实私有仓库路径）：`private.containix.invalid/containix-private`。真实私有模块/包前缀不得写入公开仓库、文档或示例，由私有流水线通过 `-forbid-module` 可重复配置并用于静态与二进制检查。
- 禁用国密/多算法 Go 库模块前缀（可扩展，修改须同步英文镜像、ADR/规格与工具测试）：
  `github.com/tjfoc/gmsm`、`github.com/emmansun/gmsm`、`github.com/deatil/go-cryptobin`、`github.com/ZZMarquis/gm`、`github.com/need-being/gmcrypto`、`github.com/GmSSL/GmSSL-Go`、`github.com/xlcetc/cryptogm`、`github.com/rongzer/gm`、`github.com/weiji-bilibili/SMGo`。
- 禁用标准库/特殊 import：`C`（cgo）、`plugin`、`unsafe`。
- 禁用原始二进制标记：上述模块前缀（原始与大小写转义形式）、`internal/crypto/private`、配置的额外私有前缀。
- Go 标准库 `crypto/*`、`golang.org/x/crypto/argon2`（#49 已锁定 v0.62.0）不在禁用范围；私有模块占位/配置前缀仅用于阻止公开仓库误引用。

### 7.4 通过/失败语义

- 退出码：`0` 通过，普通模式输出 `cryptocheck: OK: N Go files[, M binaries]; no SM/private implementation found`，`-binary-only` 输出 `cryptocheck: OK: N binaries (binary-only); no SM/private implementation found`；`1` 有违规，stderr 逐条输出 `<path>[:line]: <rule>: <detail>` 与 `cryptocheck: FAILED: ...`；`2` 用法/IO/读取二进制失败（含 `-binary-only` 未提供 `-binary`）。
- 任何规则命中即失败，无“只警告”模式；不存在代码内忽略标记（如 `//cryptocheck:ignore`）；例外只能通过修改 ADR/规格与工具清单并评审，不得在 CI 中禁用检查或泄放退出码。检查工具本身不执行网络/不修改仓库（只读扫描与 `go tool nm` 只读调用）。
- `mise run crypto-check` 静态检查失败会阻断 `mise run verify` 与 CI `go` job；`mise run build` 二进制检查失败会阻断二进制上传/镜像构建；Dockerfile 构建阶段 `-binary-only` 检查失败阻断镜像构建。

### 7.5 防误报、例外与残余风险

- 仅按 Go AST import、模块指令、构建约束、实际构建配置命令行与二进制 build info/显式标记判定；**不做** `sm`/`SM`/`gmsm` 等宽泛子串扫描，因此注释、字符串、标识符（如 `small`/`sms`）、文档/ADR/规格中对国密标准或禁用库的说明不会误报；`docs/` 不参与源码/配置扫描；构建配置的整行/行内注释不触发规则，也不能满足必需命令（有反例测试）。
- `tools/cryptocheck` 自身源码/测试包含禁用路径/占位字符串作为数据（不是 import），不触发；测试夹具在 `t.TempDir()` 创建，不落在仓库。
- 负向构建标签守卫只允许 `!containix_private_crypto` 原始否定形式并在私有标签为真时对其他标签任意赋值恒假的表达式；任何正向、混合、析取或嵌套取反表达式拒绝。
- 二进制字符串扫描只用明确模块路径/私有包路径标记（含 `!` 大小写转义）；不对通用 `SM` 字节、算法名称或合法标准库字符串做匹配；`go tool nm` 仅对无符号表输出跳过，其他失败报告 `binary-symbol-check`。
- `crypto-gm/` 默认扫描；仅显式 `-local-dev` 且 Git 确认被忽略+未被跟踪时跳过，不是公开源码豁免。`dist/`、`bin/`、`.tmp/` 默认扫描 `.go` 源文件；`vendor/` 存在本身即失败。文档/规范提到的禁用库名称是说明性占位；新增真实依赖/真实私有前缀必须走 ADR/私有流水线配置，不在检查器中加白名单静默放行。
- **残余风险与人工评审边界**：本检查器不分析 `.s` 汇编、`.syso` 目标文件、编译器指令/链接器注入，也无法识别完全本地手写且不命中禁用 import/模块/字符串/符号标记的 SM 算法实现；`unsafe` 已作为禁用 import 由 R2 强制拒绝，但 `unsafe` 的间接使用/汇编/自写密码实现仍需人工评审。公开仓库变更涉及密码、汇编（`.s`/`.syso`）、构建脚本/标签、`unsafe` 或密码依赖时必须经 CODEOWNERS/指定安全评审人审查；检查器门禁不能替代人工评审，也不能证明“绝对无国密代码”。（当前仓库不含 `.s`/`.syso` 文件，新增此类文件不属于正常业务变更。）

### 7.6 当前测试状态与下游

- 已落地：`internal/crypto/spec_test.go` 校验信封/密钥环 JSON 字段、常量上限、算法/用途/状态与错误哨兵；#41 新增 `provider_standard_test.go`/`envelope_test.go`/`keyring_test.go`/`mac_test.go`/`rotation_test.go` 覆盖标准 provider 能力与失败语义、v1 信封规范/AAD/严格解析/篡改/上下文/上限/过期与退役/随机失效/并发往返、密钥环严格校验与只读状态迁移/脱敏输出、`SignMAC/VerifyMAC` 与双读验签、重加密引擎的 DryRun/FailFast/续跑/CAS 冲突重试/并发/致命错误；`internal/store/rotator_test.go` 在 SQLite 临时文件库与 `CONTAINIX_TEST_POSTGRES_DSN` PostgreSQL 上覆盖全部可写加密列、只读 `stacks.git_auth`、NULL 跳过、幂等/DryRun/FailFast/并发 Rotator 与后端 CAS/只读保护；`internal/app/crypto_test.go` 覆盖启动构造/日志摘要脱敏/非法密钥环 fail-closed；`tools/cryptocheck/main_test.go` 覆盖干净仓库、真实仓库通过、禁用 import（含 `unsafe`/`plugin`/`C`）/模块/replace、go.sum 与 go.mod 大写转义（`!z!z!marquis`）与超长 go.sum 行、构建约束正例/混合/析取/嵌套取反反例与 BOM/超长首行/块注释含 `package`/块注释内标签反例、构建配置规则（含 `GOFLAGS=-tags=`、注释反例、注释不能充当必需命令、Dockerfile `-binary-only` 要求）、`go.work`/`vendor`、默认扫描 `crypto-gm/`/`dist/`/`bin/`/`.tmp/`、`-local-dev` Git 忽略/未跟踪/强制跟踪条件、`-forbid-module` 可配置前缀、build info 规则、二进制 raw string 与符号实测（真实构建）、无符号表跳过与 `go tool nm` 执行错误报告、内部临时模块的 Docker build stage 等价模拟（仅 COPY 文件 + `-binary-only`）与真实 Dockerfile 断言；`mise run crypto-check` 与 `mise run build` 的二进制检查接入 verify/CI/Dockerfile；`-forbid-module` 末尾 `/` 规范化有测试覆盖。
- 已落地（#49）：`internal/crypto/password_argon2.go` 标准 provider `argon2id` 实现（`golang.org/x/crypto v0.62.0` `argon2/IDKey`，PHC 格式 `$argon2id$v=19$m=65536,t=3,p=4$<salt_b64>$<hash_b64>`，盐 16 字节/输出 32 字节，严格解析与参数上限、低参数 `needsRehash`、超长口令与随机失败 fail-closed），以及 `password_argon2_test.go` 测试。
- #51 已落地 `user_totp.secret_encrypted`（20 字节随机 secret 的 v1 信封，上下文 `containix:v1:user_totp.secret_encrypted:<user_id>`，setup 一次返回 secret/URI/二维码，密钥环缺失/不可用 fail-closed 503，随机源失败 fail-closed）。未落地（下游）：#66/#132/#133 审计锚点与游标业务衔接；#76/#77/#81 Agent 凭据/入网 secret；#107/#118/#125/#126/#136/#137 其余秘密字段服务层接入；#153 镜像最终化（保留 binary check）；#156 发布 SBOM/签名（公开 SBOM 无私密模块）；#157 许可/脱敏；私有 provider 叠加层与私有构建流水线；重加密运维入口/调度（#155）。未完成前不得视为全部业务字段或私有构建验收通过。

## 8. 配置、运维与备份衔接

- 配置变量：`CONTAINIX_KEYRING_FILE`（显式只读文件路径，不是 `_FILE` 派生变量；空值仅允许无 HA/多进程信号的单进程）。不新增密钥材料环境变量或命令行参数；KMS/Vault 等外部密钥服务不在 v0.1 范围内，未来引入须另立 ADR（不违反“无外部依赖”与离线部署原则）。外部密钥代理可把解密后的密钥环文件只读挂载到该路径，应用只读取文件。
- 启动：按 §3.3 校验；失败不监听端口，错误不回显内容；无热加载；配置/密钥环变更通过两阶段滚动重启生效。
- 备份：密钥环必须单独加密离线备份，包含所有历史 `key_id` 与材料（包括 secondary 与必要的审计锚点验证密钥），不与数据库/存储备份混放；轮换后立即备份新密钥环；恢复时先恢复密钥环再启动并验证解密/验签（部署基线 §7.4）。
- 密钥环丢失不可恢复：加密列永久不可解密、历史审计锚点不可验证；应在运维手册/演练中明确。生产建议监控密钥到期（`not_after`）、轮换任务剩余计数与启动 provider/算法日志。

## 9. 下游验收映射

| 承接 | 最低必测断言/落点 |
| --- | --- |
| #38 配置与组合根 | 读取 `CONTAINIX_KEYRING_FILE`（空/缺失/不可读/非法/超限 fail-closed）；HA/多进程要求 keyring+cursor 主用；错误不回显材料；无热加载/两阶段重启语义；启动 provider 校验；`mise run crypto-check` 仍通过。 |
| #41 标准实现与轮换 | **已落地**：标准 provider 注册/能力表；信封字段/严格解析/AAD/上下文/限制/篡改/跨行替换/算法与密钥不匹配/未知版本；nonce 随机且不复用；keyring 严格解析/重复/主用唯一/退役材料/算法校验/不支持算法启动失败；双读单写、CAS 重加密/并发/断点续跑/回滚/失败报告；错误不含秘密；双方言 SQLite 临时文件库/PG 测试；`*_encrypted` 列表与明文仅一次返回仍由下游业务 service（#51/#107/#118/#125/#126/#132/#136/#137）验收。 |
| #49/#51 认证与 TOTP | Argon2id PHC 参数/重哈希/dummy 校验接入 `PasswordHasher`（#49 已落地 `internal/crypto` 实现与 `internal/identity` dummy/信号量接入）；TOTP secret 经信封+context `user_totp.secret_encrypted:<user_id>` 存储、仅 setup 响应一次（#51）；随机源失败 fail-closed。 |
| #54/#57/#64 令牌/会话/API Key | 令牌格式与 `crypto/rand`/随机源能力一致；SHA-256 哈希格式不被 provider 静默改变；生成失败不降级。 |
| #66/#132/#133 审计 | 锚点 `SignMAC("audit_anchor", ...)` 含 key_id；主用签名/次用验签/未知/退役失败；锚点轮换保留旧 key_id 可验；`prune` 标记；不重签历史锚点；密钥材料不落库/日志。 |
| #76/#77/#81 Agent 凭据与入网 | `environment_enrollment.secret_encrypted` 信封与轮换；节点凭据仅哈希；Agent `AGENT_CREDENTIAL_FILE` 0600 不依赖服务端 keyring；Agent 二进制 no-SM 检查；入网 secret 轮换与 keyring 轮换独立。 |
| #107/#118/#125/#126/#136/#137 秘密字段 | 每个 `*_encrypted` 列使用规范 context、创建/更新写主用、读取解密、列表/详情不返回明文；缺失/损坏密钥失败不泄露；迁移/兼容只读 `stacks.git_auth` 拒绝新写。 |
| #153/#156/#157 镜像与发布 | 公开镜像启动 provider 检查/无国密；Dockerfile 二进制检查保留；公开 SBOM 不含私有/SM 依赖；私有构建独立流水线与 SBOM；许可与脱敏；`mise run verify`/release 通过。 |
| #37 已落地检查 | `internal/crypto` 契约常量/JSON/错误测试；`tools/cryptocheck` 规则与防误报测试；`mise run crypto-check` 在 verify/CI；`mise run build`/Dockerfile 二进制检查。 |

## 10. 未决项、风险与评审点

- **状态**：本文与 ADR 0025 均为草案（待评审）；评审通过前不得标注已采纳。功能落地进度以 §7.6 为准；未完成的下游项不得声称验收通过。
- **待评审确认**：
  1. 密钥环字段细节：`created_at`/`not_after` 是否必需/可选、状态名 `primary/secondary/retired`、`retired` 禁止材料、密钥材料长度与密钥环文件上限（256 KiB/64 条）是否合适；是否需要对密钥环文件再加完整性校验/签名。
  2. 私有 provider 是否强制包含标准算法以实现零停机混合轮换（本文要求包含历史算法直到退役）；私有算法 ID/模式（如 SM4-GCM vs SM4-CTR+SM3）由私有规格定稿，公开侧只固定注册/自描述 envelope 语义。
  3. 游标签名与 ADR 0010 游标编码的最终衔接（`cursor` 用途 HMAC 值如何附加到不透明游标）；HA 是否要求 envelope 主用密钥也必填（本文要求 cursor 必填、envelope 缺失时写入 fail-closed）。
  4. 重加密触发方式与入口（后台任务/运维子命令/管理端点）及默认批次/调度（#155 定稿；#41 已提供库 API/`Rotator` 与 store 适配，未落地 CLI/后台/管理入口）；是否允许按需惰性重加密（当前只允许显式轮换任务，不在读路径写库）。
  5. 密钥轮换周期与用量监控（NIST SP 800-57 / SP 800-38D 2^32 限制下应用无法跨副本计数；是否接受仅靠保守周期/`not_after` 与运维监控）；未来 KMS/HSM 接入另立 ADR。
  6. 口令哈希是否允许私有 profile 注册额外 PHC 算法及其参数/合规评估；审计锚点 HMAC 私有算法字段的兼容评测（ADR 0013 现有 HMAC-SHA256 默认）。
  7. 禁用清单与 `tools/cryptocheck` 规则的演进治理（新增库/构建配置形态变更需同 PR 更新规格/工具/测试）。
- **已知风险**：非热加载导致轮换需要两次滚动重启与运维协调；错误密钥环可在重启时导致 fail-closed 不可用；主用密钥/密钥环丢失不可恢复；跨副本无法精确强制 2^32 次加密次数上限（依赖保守轮换与监控）；兼容只读 `stacks.git_auth` 旧密文仍需 `envelope` 解密能力且不能新写；私有构建的供应链/许可/SBOM 独立治理，公开检查不能替代私有验收；#41 已落地标准 provider/信封/密钥环加载/重加密引擎与测试（见 §7.6），#49 已落地 Argon2id 口令哈希；私有 provider/私有构建流水线、业务字段与审计锚点/游标衔接、轮换运维入口（#155）仍待下游落地。no-SM 检查器的残余风险（不分析 `.s`/`.syso`/编译器或链接器注入/本地手写 SM 实现；禁用 import 无法替代代码语义审查）必须由 CODEOWNERS/人工安全评审覆盖；公开仓库只使用 `.invalid` 占位私有前缀，真实私有前缀由私有流水线 `-forbid-module` 配置。`-local-dev` 跳过 `crypto-gm/` 依赖 Git 可验证忽略且未被跟踪，非 Git/强制跟踪/未忽略环境不会跳过。

## 11. 来源

以下官方文档/标准于 2026-12-25 查阅/核对；版本与来源升级须重新核对并记录（另见[工具链与官方来源](../dev/tooling.md)）：

- Go 1.27.5 构建约束与 `internal` 导入规则：https://go.dev/cmd/go （Build constraints、Internal packages） · https://go.dev/doc/modules/layout · 本机 `go help buildconstraint`/`go doc` 核对。
- Go `plugin` 包及限制（CGO、平台、精确匹配）：https://pkg.go.dev/plugin （Warnings 与 `plugin_dlopen.go` 构建约束 `cgo`）。
- Go 标准库密码 API（本机 Go 1.27.5 `go doc` 核对）：https://pkg.go.dev/crypto/cipher#AEAD · https://pkg.go.dev/crypto/cipher#NewGCM · https://pkg.go.dev/crypto/aes#NewCipher · https://pkg.go.dev/crypto/rand · https://pkg.go.dev/crypto/hmac · https://pkg.go.dev/crypto/sha256 · https://pkg.go.dev/crypto/subtle · https://pkg.go.dev/crypto/hkdf 。
- AES-GCM 随机 IV 唯一性与 2^32 调用约束：NIST SP 800-38D https://csrc.nist.gov/pubs/sp/800/38/d/final · https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38D.pdf （§8）。
- 密钥管理与 cryptoperiod/轮换：NIST SP 800-57 Part 1 Rev. 5 https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final · OWASP Key Management Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html · OWASP Cryptographic Storage Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html · OWASP Secrets Management Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html 。
- 国密算法公开标准资料（仅作标准编号/范围引用，不实现算法）：GM/T 0002-2012《SM4 分组密码算法》、GM/T 0003-2012《SM2 椭圆曲线公钥密码算法》（第 1–5 部分）、GM/T 0004-2012《SM3 密码杂凑算法》、GM/T 0009-2012《SM2 密码算法使用规范》；对应国家标准 GB/T 32907-2016、GB/T 32918.1–5（2016/2017）、GB/T 32905-2016、GB/T 35276-2017；国家密码管理局公告第 23/24 号与《密码标准使用指南》GM/Y 5001-2021（https://www.oscca.gov.cn · http://www.gmbz.org.cn · https://niccs.org.cn/niccs/Notice/pc/content/content_1937429502295019520.html ，2026-12-25 查阅）。SM2 签名算法另列入 ISO/IEC 14888-3:2018，SM3 列入 ISO/IEC 10118-3:2018。
- 项目内规范与决策：[ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)、[ADR 0013](../adr/0013-audit-hash-chain.md)、[ADR 0023](../adr/0023-deployment-config-observability-baseline.md)、[ADR 0024](../adr/0024-operations-tooling-image-baseline.md)、[数据模型](../data-model.md)、[安全基线](./security-baseline.md)、[部署、可观测性与外挂工具基线](./deployment-observability-baseline.md)、[非功能能力决策表](./non-functional-decisions.md)。
