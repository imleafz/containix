# ADR 0013：审计哈希链与防篡改锚点

[English](../../en/adr/0013-audit-hash-chain.md)

> 状态：草案（待评审）

## 背景

矩阵 AUD-05 要求按副本哈希链 + HMAC-SHA256 锚点、密钥轮换与历史 `key_id`、保留期删除登记为 `prune` 不算篡改、未配置签名密钥 `enabled=false` 且校验 403 `FEATURE_DISABLED`，并明确尾部整段删除与 HMAC 对称性是已知约束。需要把链结构、封锚节奏、裁剪与验证语义写成可执行决策。

## 决策

- 链模型：每个服务器实例启动注册一条独立审计链 `chain_id`，链内 `chain_seq` 从 1 递增；行至少含 `id`、`chain_id`、`chain_seq`、`prev_hash`、`row_hash`。行哈希为 SHA-256 对规范序列化行内容（长度前缀编码，固定字段顺序含 `id`、链 ID、序号、双时间戳、动作、严重度、结果、主体、团队/环境、资源、脱敏 `details`、`request_id`）+ `\x00` + `prev_hash`；创世前驱为全零哈希（#66 已落地 `internal/audit.computeRowHash`/`VerifyRowHash`）。每副本按 `audit_chains(chain_id)` 数据库行锁串行追加（PostgreSQL `FOR UPDATE`、SQLite `BEGIN IMMEDIATE`）并以 `last_seq` 条件更新 CAS 保证严格链序，进程内互斥锁不跨越数据库调用，避免全局链争用与锁反转死锁。
- 锚点：leader 周期性封锚，默认每 5 分钟或每链 100 行（先到者），覆盖连续 `from_seq..to_seq`，记录 `head_hash`、活跃 `key_id`、HMAC-SHA256 `mac` 与前一个锚点的 MAC；关停让位前封锚。锚点连续覆盖缺失视为篡改或异常。
- 密钥与轮换：签名密钥由 `CONTAINIX_KEYRING_FILE` 的 `audit_anchor` 用途密钥提供（格式、主用/次用/退役与两阶段轮换见[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md)与 [ADR 0025](./0025-crypto-suite-private-assembly-and-key-rotation.md)，草案待评审），至少 32 字节随机密钥；HMAC 算法由密钥环条目 `alg` 决定（公开标准 profile 为 HMAC-SHA256），输入包含 `key_id`；新锚点使用当前 `primary` 主用密钥，`secondary` 历史密钥保留用于验签（不重签历史锚点）；`retired`/未知 `key_id` 校验失败/不可验证，不得判为通过；密钥不得出现在日志、接口或审计行。未配置密钥（无密钥环或无 `audit_anchor` 用途）：不写锚点、`GET /audit/attestation` 返回 `enabled=false`、`POST /audit/attestation/verify` 返回 403 `FEATURE_DISABLED`。
- 保留清理：清理事务先写签名 `kind=prune` 标记（记录链、裁剪到的序号与边界哈希）并推进链裁剪水位，再删除过期行；校验把被 `prune` 覆盖的缺口视为合法删除。清理由单例（leader 或任务队列租约）执行，并写 `audit.retention_applied` 强制审计。
- 校验接口：`GET /audit/attestation` 返回启用状态、活跃/历史 `key_id`（仅标识）、逐链摘要（首尾序号、已封锚、已裁剪、未封尾长度）与已知限制；`POST /audit/attestation/verify` 校验保留范围内行哈希、链序、锚点 MAC/连续覆盖与 `prune` 标记，默认全量保留数据（范围参数由 #66 在 [ADR 0019](./0019-api-contract-and-route-conventions.md)/API 契约规格内定稿并在 OpenAPI 声明），返回 `valid`、逐链结果与首个失败位置且不泄露敏感值。
- 写入失败：变更操作审计行与业务变更同事务，失败整体回滚（fail-closed）；认证/拒绝等独立安全事件同步写入，失败返回 503 并记错误，不得静默成功。
- 已知边界：可发现行篡改、缺行、断链、锚点缺失/乱序；无法发现整段尾部（未封尾或连同锚点一起）删除；HMAC 为对称认证，能验签者也能伪造；第三方独立验签或外部只追加见证需另立 ADR。

## 备选方案

- 全局单链：所有副本写同一链产生热点与锁竞争，影响写入吞吐，否决；按副本分链并以锚点校验覆盖。
- 每行直接 HMAC 存储：可发现单行篡改，但缺少链式缺行/重排检测，且每行都依赖密钥；改用无密钥行哈希链 + HMAC 锚点。
- 外部 WORM/对象锁存储作事实源：部署依赖重且不在 v0.1.0 范围；留作未来独立验签/外部见证 ADR。
- 清理时一并删除锚点不留痕：无法区分正常裁剪与篡改，否决；必须写签名 `prune` 标记。

## 后果

- 保留期裁剪会留下 `prune` 标记与锚点数据，需长期保留并纳入备份；验证复杂度低于全量单链但需要逐链汇总。
- 未配置签名密钥时不提供防篡改保证，界面/接口必须明确显示禁用状态。
- 需单元与集成测试覆盖链/锚/裁剪/轮换/篡改检测（`internal/audit`），schema 由 #31 定稿。

## 来源

- https://www.rfc-editor.org/rfc/rfc2104.html
- https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
