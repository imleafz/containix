# ADR 0025：CryptoSuite 契约、私有装配与密钥轮换

[English](../../en/adr/0025-crypto-suite-private-assembly-and-key-rotation.md)

> 状态：**草案（待评审）**

## 背景

[认证、授权与安全基线](../specs/security-baseline.md) 固定了令牌格式/SHA-256 哈希、Argon2id 口令哈希、TOTP 与敏感字段只写不读；[ADR 0013](./0013-audit-hash-chain.md) 要求审计锚点 HMAC-SHA256 + `key_id` 与历史密钥验签；[数据模型](../data-model.md) 固定 `*_encrypted` 列必须以信封存于 `TEXT` 且密钥材料永不落表；[ADR 0023/0024](./README.md) 固定 `CONTAINIX_KEYRING_FILE` 只读挂载、缺失 fail-closed、独立密钥备份、镜像 `CGO_ENABLED=0` 与公开二进制不含国密实现；协作规范要求公开仓库使用标准密码（AES-256-GCM 等）而私有构建可接入国密实现。此前信封字段/大小上限/上下文绑定、CryptoSuite 能力边界、密钥环格式（主用/次用/退役）、轮换/重加密语义与默认构建 no-SM 检查均未定稿，#38/#41/#49/#51/#66/#76/#77/#104–#107/#118/#125–#137/#153/#156 缺少统一输入。

## 决策

规范契约、常量、检查规则与下游测试映射见[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md)（草案，待评审）。本 ADR 固定以下决策：

- **接口与能力边界**：`internal/crypto` 暴露 `Provider`（算法原语）/`CryptoSuite`（装配后门面）/`PasswordHasher`/`KeyringLoader`/`Rotator` 契约与稳定哨兵错误；能力分为 AEAD、随机源、哈希、HMAC、KDF、口令哈希与签名，各自使用显式算法标识。标准公开 profile：`aes-256-gcm`（12 字节 CSPRNG nonce、16 字节标签）、`hmac-sha256`、`sha256`、`hkdf-sha256`、`argon2id`（#49 已接入 `golang.org/x/crypto v0.62.0`，参数按安全基线）、`ed25519`（保留可选）；协议必需算法（TLS、TOTP HMAC-SHA1、OIDC/SAML 验签）与 v0.1 固定持久化哈希格式（token/audit 行 SHA-256 hex）不因 provider 存在而静默改变。所有失败显式返回，绝不回退明文、其他密钥/算法或其他 provider；错误文本不含密钥/明文/nonce/密文/配置值；MAC/口令/上下文比较常量时间。
- **v1 信封与上下文绑定**：`*_encrypted` 列（及兼容只读 `stacks.git_auth`）存严格 JSON：`v`（=1）、`alg`、`key_id`、`nonce`、`ciphertext`、`context`，base64url 无填充；`AAD = "containix-envelope-v1" || 0x00 || "1" || 0x00 || alg || 0x00 || key_id || 0x00 || context`。context 规范格式 `containix:v1:<table>.<column>:<record-key>`，逐列固定映射（user_totp、environments、environment_enrollment、identity_providers、audit_forwarders、notification_channels、helm_repos、oidc_auth_states 与只读 stacks.git_auth），读取时必须与期望上下文匹配，防止跨行/跨列替换。上限：明文 512 KiB、信封 1 MiB、context 256 字节、key_id 64 字节、alg 32 字节；未知版本/字段/编码/超限/未知或退役 key_id/算法不匹配一律拒绝。**无 schema 变更。**
- **密钥环与来源**：密钥仅来自只读 `CONTAINIX_KEYRING_FILE` 的严格 JSON v1 文件（≤256 KiB、≤64 条，不提供材料环境变量/命令行/热加载，不引入 KMS 外部依赖）。条目含全局唯一 `id`、`purpose`（`envelope`/`audit_anchor`/`cursor`）、`alg`、`state`（`primary` 主用唯一可写 / `secondary` 次用只读 / `retired` 退役禁止使用且无材料）、base64url 材料、`created_at`、可选 `not_after`。启动时按当前 provider 校验所有密钥算法：非法/歧义/不受支持均启动 fail-closed 且不监听；路径缺失时仅单进程允许缺省（信封写入 `ErrKeyringMissing`、审计锚点 `enabled=false`、进程内临时游标密钥）；HA/多进程信号要求密钥环且含 `cursor` 主用密钥；`audit_anchor` 可选（缺省 `enabled=false`）；缺失 `envelope` 主用时写入 fail-closed。
- **默认公开构建与私有装配**：公开构建只走标准 provider；公开仓库/`go.mod`/`go.sum`/公开二进制不得包含国密或私有实现。私有构建采用**同模块路径私有叠加层 + 私有 Go 模块依赖 + `containix_private_crypto` 构建标签**：公开仓库以 `//go:build !containix_private_crypto` 提供 `NewDefaultProvider` 并用无标签编译期引用使公开仓库在私有标签下编译失败；私有仓库提供 `//go:build containix_private_crypto` 的同名 provider（组合标准算法以兼容历史数据直至轮换完成 + 私有国密算法）与私有实现，内部流水线在公开 release 不可变 commit 的临时工作区叠加后以 `CGO_ENABLED=0 -trimpath -tags containix_private_crypto` 构建并校验 build info 标签/私有依赖/启动 provider 校验。标准构建遇到含私有/国密算法的密钥环启动失败；私有部署密钥环以私有算法为主用；无运行期环境变量切换/隐式降级；不采用需要 CGO 且依赖精确匹配的 Go `plugin`，也不在公开仓库放私有 import 的标签占位文件。私有依赖/许可/SBOM 留存私有版图，公开 SBOM 不含私有模块。
- **轮换与重加密**：两阶段滚动重启（新密钥先以 `secondary` 分发到全部副本，再提升 `primary` 并降级旧密钥，最后退役并移除材料）；读路径主用+次用双读，写路径只主用单写；`Rotator.Rotate` 按行以旧信封字符串条件更新（乐观并发 CAS）重加密，失败不覆盖、幂等可续、`DryRun`/`FailFast`/批次默认 100 上限 1000，可由 #15 租约单实例运行但并发安全由 CAS 保证；回滚主用保留已写入的新密钥为 `secondary`，不删除曾用密钥；审计锚点不重签，旧 `key_id` 保留 `secondary` 至保留期结束（未知/退役验签失败）；游标签名同两阶段，退役后旧游标按部署基线 `400 INVALID_CURSOR`；密钥环单独加密离线备份并保留全部历史 key_id（与 #36 基线一致）。服务端/Agent 凭据衔接：节点凭据只存 SHA-256 哈希不加密；入网 `cnxe_` 经 `environment_enrollment.secret_encrypted` 信封；Agent `AGENT_CREDENTIAL_FILE` 0600 不使用服务端密钥环；notification/identity/audit_forwarder/helm_repo/OIDC PKCE 等秘密字段全部使用 v1 信封与规范 context（scan 在 v0.1 无加密凭据列）。
- **默认构建 no-SM 检查**：新增纯 Go 工具 `tools/cryptocheck`（标准库），默认静态检查 go.mod/go.sum 禁用模块（含 Go `!x` 大小写转义反转义匹配）与 `replace`、禁止 `go.work`/`vendor`、全部 `.go` 文件 AST import（含测试/工具以及默认扫描的 `crypto-gm`/`dist`/`bin`/`.tmp` 等目录；禁止 `C`/`plugin`/`unsafe`）、构建约束（严格校验：仅允许原始 `!containix_private_crypto` 否定形式并在私有标签为真时对其他标签任意赋值恒假的顶层合取守卫，拒绝正向/混合/析取/嵌套取反）、构建配置（只检查实际 `RUN`/`run`/命令与 `GOFLAGS`/`ENV`/`ARG`/`COPY`/`ADD` 指令并忽略注释；`mise.toml` `CGO_ENABLED="0"`、`Dockerfile` `ENV CGO_ENABLED=0` 且实际 `RUN tools/cryptocheck -binary-only`、`ci.yml` 实际命令含 `mise run crypto-check` 与 `mise run build`、禁止 `-tags`（含 `GOFLAGS=-tags=`）/私有占位或配置前缀/禁用模块）；`-binary-only` 仅检查二进制（供仅含 COPY 文件的最小 Docker build stage 使用，跳过源码/配置检查；未传 `-binary` 退出码 2）；`-forbid-module` 可配置真实私有模块/包禁用前缀（公开文档只写 RFC 2606 `.invalid` 占位 `private.containix.invalid/containix-private`，不写真实私有路径）；`-local-dev` 仅在 Git 确认 `crypto-gm/` 被忽略且未被跟踪时允许跳过它（默认扫描）；`-binary` 模式用 `debug/buildinfo` 检查主模块/依赖/`CGO_ENABLED=0`/无 `-tags`、原始字节扫描禁用模块（原始与转义）与 `internal/crypto/private` 路径、未剥离时 `go tool nm` 符号扫描（仅无符号表输出跳过，执行错误报告 `binary-symbol-check`）。`mise run crypto-check` 纳入 `mise run verify`，CI `go` job 与 `mise run build` 执行完整检查，Dockerfile 构建阶段执行 `-binary-only` 检查；退出码 0/1/2 语义固定，规则与禁用清单见规格 §7。不做 `SM`/`gmsm` 宽泛子串扫描避免误报，文档/注释/测试字符串不触发；无代码内忽略标记。**残余风险**：不分析 `.s`/`.syso`、编译器/链接器注入或本地手写且不命中禁用标记的 SM 实现；密码/汇编/构建标签/`unsafe`/密码依赖变更须经 CODEOWNERS 指定安全评审人工复核。#37 已交付契约常量/接口/错误与接缝骨架及 `tools/cryptocheck`/mise/CI/Dockerfile 接入；#41 已落地标准 provider、v1 信封、密钥环严格加载/状态迁移辅助、双读单写 CAS 重加密引擎与 `internal/store` 双方言适配及测试（Go 1.27 标准库，无新增外部依赖）；#49 已落地 Argon2id 口令哈希（`golang.org/x/crypto v0.62.0`）；私有 provider/私有构建流水线、业务字段/审计锚点/游标衔接与重加密运维入口（#155）仍待下游落地。

## 备选方案

- Go `plugin` 动态加载国密实现：依赖 CGO、平台受限、工具链/依赖必须完全一致、race detector 支持差、静态只读镜像不可行；否决。
- 公开二进制保留国密代码并用环境变量/配置切换：直接违反公开二进制不得包含国密实现的硬约束，且引入运行期静默降级风险；否决。
- 公开仓库提交带 `containix_private_crypto` 标签并 import 私有模块的占位文件：`go mod tidy`/模块图在公开环境解析私有依赖并泄露路径，`go build` 行为受标签污染；否决。
- 公开仓库内置“示例 SM 实现”或复制私有算法：违反约束、增加合规与许可风险；否决。
- 把契约提升为公开稳定库 API 并由独立私有模块自建完整 `main`：扩大公开 API 维护面、仍需公开组合根；当前保留内部契约与同模块路径私有叠加层，未来可评估。
- 引入外部 KMS/Vault/HSM 作为 v0.1 密钥来源：增加外部依赖与离线部署复杂度，违背无外部依赖原则；v0.1 采用只读密钥环文件（外部密钥系统可通过文件代理挂载），未来另立 ADR。
- 读时自动惰性重加密全部行/切换主用后立即删除旧密钥/自动重签历史审计锚点：并发写与回滚下会产生不可解密数据或破坏审计链；否决，采用两阶段分发 + 显式 CAS 重加密 + 保留 secondary。
- 在公开构建用宽泛子串（`sm`/`gmsm`）扫描源码：大量误报（`small`/`sms`/文档字符串）；否决，改为 AST import、模块指令、构建约束、显式构建配置与 build info/显式标记扫描。

## 后果

- #38 已按规格加载 `CONTAINIX_KEYRING_FILE`、执行启动校验与 HA 要求（复用 #41 同一 loader，失败不监听且不泄露值）；#41 已实现标准 provider（AES-256-GCM/随机源/HMAC/SHA-256/HKDF/口令钩子）、严格信封编解码/AAD/上下文/限制/错误、密钥环加载/校验、`Rotator` 双读单写 CAS 重加密、`internal/store` 双方言适配与单元/双方言/集成测试；全部 `*_encrypted` 列的业务 service 接入与审计锚点/游标衔接仍由 #51/#66/#76/#77/#104–#107/#118/#125–#137 完成；#49 已接入并锁定 Argon2id 口令哈希（`golang.org/x/crypto v0.62.0`）；#153/#156/#157 保留二进制检查并将无私有/SM 依赖写入公开 SBOM/许可边界。
- 运维需执行两阶段滚动重启轮换与单独加密离线备份密钥环；密钥环/密钥丢失不可恢复；`retired` 或缺失密钥会导致 fail-closed 解密失败，需要恢复备份或保持 secondary 直到重加密/保留期完成；没有热加载。非热加载带来两次滚动重启协调成本；跨副本无法精确强制 AES-GCM 2^32 次加密上限，依赖保守周期/`not_after` 与运维监控。
- 现状：文档草案（待评审）+ #37 契约骨架/检查门禁 + #41 标准实现（provider、v1 信封、密钥环加载/状态迁移与重加密引擎/`internal/store` 适配及测试，Go 1.27 标准库无新增外部依赖）；**私有 provider 与私有构建流水线、全部业务 `*_encrypted` 服务层接入/审计锚点/游标衔接、重加密运维入口（#155）尚未实现**（#49 已落地 Argon2id 口令哈希），不得声称全部业务或私有构建验收通过。检查器存在已文档化的残余风险（`.s`/`.syso`/本地手写 SM 算法、非禁用标记的绕过需人工评审/CODEOWNERS 复核），门禁不替代安全评审。
- 草案待评审点见规格 §10（密钥环字段/上限、私有算法组合与 ID、游标签名与 ADR 0010 衔接、重加密入口/调度、轮换周期/用量、口令哈希与审计锚点私有算法、禁用清单治理）。

## 来源

- 项目规范与决策：[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md)、[认证、授权与安全基线](../specs/security-baseline.md)、[部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md)、[数据模型](../data-model.md)、[非功能能力决策表](../specs/non-functional-decisions.md)、ADR 0013、ADR 0016、ADR 0023、ADR 0024。
- Go 1.27.5 官方文档（2026-12-25 本机 `go doc`/web 核对）：构建约束与 internal 规则 https://go.dev/cmd/go · 模块布局 https://go.dev/doc/modules/layout · plugin 限制 https://pkg.go.dev/plugin · `crypto/cipher`（`NewGCM`/`AEAD`）、`crypto/aes`、`crypto/rand`、`crypto/hmac`、`crypto/sha256`、`crypto/subtle`、`crypto/hkdf`（https://pkg.go.dev/crypto/cipher 等）。
- NIST SP 800-38D GCM（§8 IV 唯一性与 2^32 限制）：https://csrc.nist.gov/pubs/sp/800/38/d/final · https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38D.pdf 。
- NIST SP 800-57 Part 1 Rev. 5（cryptoperiod/轮换）：https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final · OWASP Key Management / Cryptographic Storage / Secrets Management Cheat Sheets：https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html · https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html · https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html 。
- 国密公开标准资料（标准编号/范围引用，不实现算法）：GM/T 0002-2012、GM/T 0003-2012（第 1–5 部分）、GM/T 0004-2012、GM/T 0009-2012 及国家/国际对应标准（GB/T 32907-2016、GB/T 32918.1–5、GB/T 32905-2016、GB/T 35276-2017、ISO/IEC 14888-3:2018、ISO/IEC 10118-3:2018）；国家密码管理局公告第 23/24 号、GM/Y 5001-2021；https://www.oscca.gov.cn · http://www.gmbz.org.cn · https://niccs.org.cn/niccs/Notice/pc/content/content_1937429502295019520.html （2026-12-25 查阅）。
