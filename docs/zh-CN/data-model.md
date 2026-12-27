# 数据模型

[English](../en/data-model.md)

> 状态：**#31 定稿；#40 运行期初始化已落地；#44 后台底座已落地；#49 本地认证/会话与 Argon2id 口令哈希已落地**。本文与 [`schema/sqlite.sql`](../../schema/sqlite.sql)、[`schema/pg.sql`](../../schema/pg.sql) 定义 v1.0.0 前的单初始 schema；形状校验由 [`tools/schemacheck`](../../tools/schemacheck/main.go)（共享 `internal/schemashape`）执行。#40 已落地 `internal/store` 双方言驱动、DDL 执行、SQLite 临时文件库约束、`schema_meta` 初始化与结构指纹；#41 CryptoSuite/信封/密钥环/重加密引擎与 store 双方言适配已落地，业务字段 service 接入仍由下游承接；#44 已落地 `event_outbox`/`event_outbox_state`/`replicas`/`leader_leases`/`tasks` 的事务 outbox、事件总线、选主副本心跳与 worker 底座（`internal/events`/`internal/ha`/`internal/worker`，见 [ADR 0027](./adr/0027-outbox-events-and-worker-runtime.md)），Store 仍不包含业务表 CRUD 或跨表 service 校验。ADR 0006–0027 仍为草案（待评审），其行为约束已映射到本文；评审结论变化时同步修订本文与两份 DDL。

## 1. 范围与状态

- **单初始 schema**：v1.0.0 前每种方言只保留一份初始 DDL——`schema/sqlite.sql` 与 `schema/pg.sql`，无迁移链、无版本化迁移目录。开发期修改 schema 必须同时修改两份 DDL、运行 `tools/schemacheck` 并重建开发数据。
- **`schema_meta`**：单行（`id = 1`）记录 `schema_name`（初始 schema 名为 `containix-initial`，由 #40 初始化写入）与 `applied_at`（UTC 毫秒）；它不是迁移账本。保持 #31 定的三列形状，不新增版本/指纹列；#40 在初始化与校验时对实际结构计算规范化指纹并与嵌入 DDL 比对。v1.0.0 前不存在 `schema_migrations` 一类版本表。
- **事实源**：数据库与共享 `STORAGE_DIR` 是唯一权威状态；进程内缓存只可有界、非权威优化（ADR 0006）。文件内容不落数据库；共享存储只保存相对对象键（`users.avatar_key`、`system_settings` JSON 中的品牌/登录路径、`audit_exports.artifact_key` 等），管理员配置的节点本地路径（如 `environment_file_roots.root_path`）不在此列。
- **下游承接**：
  - #38 配置与组合根：SQLite 本地数据目录/锁文件、WAL/PRAGMA、HA fail-closed；不新增表。
  - #39 领域基础类型：UUIDv7、UTC 毫秒、Secret、错误模型与字段错误；映射本文字段约定，API 响应外壳/错误码/分页/并发/幂等约定见 [API 契约规格](./specs/api-contract.md) 与 [ADR 0019](./adr/0019-api-contract-and-route-conventions.md)（草案，待评审）。
  - #40 Store 双方言与单初始 schema 初始化：**已落地** `internal/store` 的纯 Go `modernc.org/sqlite` 与 `pgx/v5` 驱动、SQLite 临时文件库（拒绝 `:memory:`）与 WAL/PRAGMA/单连接/锁交接、PostgreSQL 连接池/超时、嵌入 DDL 的 `Initialize`/`VerifySchema`、`schema_meta` 单行初始化与结构指纹（ADR 0026，草案待评审）。#40 显式测试项已在 `internal/store`/`internal/schemashape` 落地：SQLite 临时文件库与 PostgreSQL（`CONTAINIX_TEST_POSTGRES_DSN` 独立 schema）执行两份 DDL/初始化，覆盖重复初始化、未知对象、`schema_meta` 缺失/篡改、指纹不一致、SQLite PRAGMA/单写约束、错误映射，以及第 6 节可由 schema 验证的唯一/外键/CHECK/级联；**服务层跨表环境一致性与最后 owner 校验仍未实现**，按第 6 节交接下游 service 测试。
  - #41 CryptoSuite：**已落地**标准 provider、`*_encrypted` 列 v1 信封加解密、密钥环严格加载/状态迁移、双读单写 CAS 重加密引擎（`internal/crypto`）与 `internal/store` 双方言适配；不改变表形状，业务列/审计锚点/游标服务层接入由下游承接。
  - #44 outbox、事件总线与 worker：**已落地** `event_outbox`、`event_outbox_state`、`replicas`、`leader_leases`、`tasks` 的读写与生命周期（`internal/events` 事务 outbox/事件总线/保留水位、`internal/ha` 租约选主与副本心跳、`internal/worker` 任务状态机/重试/取消/回收/排空，以及 `internal/app` 组合根装配；PG 提交顺序由事务级 advisory lock 串行化 outbox 插入，SQLite 单进程使用本地 leader 与进程内广播）。SSE 端点/授权过滤与业务任务处理器仍由下游承接。

## 2. 全局约定

| 约定 | 规则 |
| --- | --- |
| 主键与时间 | 业务主键统一 `TEXT` 存储 UUIDv7；时间统一 UTC 毫秒整数。SQLite 使用 `INTEGER`（64 位亲和），PostgreSQL 使用 `BIGINT`；两者归入同一整数类型族。时间列必须以 `_at` 结尾，便于形状校验检查宽整数。 |
| 单行表 | `schema_meta.id`、`system_settings.id`、`event_outbox_state.id` 固定 `id = 1` 并带 `CHECK (id = 1)`；写入用条件更新或 `INSERT ... ON CONFLICT` 语义由 #40/#44 实现。 |
| 布尔与枚举 | 布尔统一 `INTEGER` 0/1 并带 `CHECK (col IN (0, 1))`；枚举用 `TEXT` + `CHECK (col IN (...))`，不使用数据库原生 enum，保证双方言等价。 |
| JSON 文本 | 负载、配置、过滤条件、结果与清单统一存 `TEXT`（合法 UTF-8 JSON，应用层校验与版本化），不使用 SQLite JSON1 或 PostgreSQL JSONB 专有行为；写入前必须脱敏，禁止密钥、口令、令牌明文。`tasks.payload` 顶层保留 `_containix_*` 前缀键供平台元数据（当前为 `_containix_idempotency`：幂等键哈希与 JCS 请求指纹，见[API 契约规格](./specs/api-contract.md)第 5.2 节）；任务处理器必须忽略保留键，不新增列。 |
| 加密信封 | 所有需落库的凭据/秘密列名为 `*_encrypted`，内容为 #41 定义的 v1 信封严格 JSON：`v`（=1）、`alg`、`key_id`、`nonce`、`ciphertext`、`context`（base64url 无填充，AAD 与逐列上下文绑定、大小上限、错误语义见[密码套件、私有装配与密钥环规格](./specs/crypto-suite-and-keyring.md)与 [ADR 0025](./adr/0025-crypto-suite-private-assembly-and-key-rotation.md)，草案待评审）；明文仅允许在创建、轮换等有权限的管理操作响应中返回，读取/列表接口不得返回。签名/HMAC 密钥材料永不落业务表；`audit_anchors.key_id` 只存标识。涉及列：`user_totp.secret_encrypted`、`environments.kubeconfig_encrypted`、`environment_enrollment.secret_encrypted`、`identity_providers.secret_encrypted`、`audit_forwarders.secret_encrypted`、`notification_channels.secret_encrypted`、`helm_repos.secret_encrypted`、`oidc_auth_states.code_verifier_encrypted`、`stacks.git_auth`（兼容只读列，仅存密文信封）。 |
| 哈希与令牌 | 会话、API Key、节点凭据、SCIM token、一次性挑战/兑换码只保存不可逆哈希（`token_hash`/`code_hash`/`state_hash` 等）与展示用前缀（`token_prefix` 等）；高熵令牌统一为 32 字节随机 base64url 明文 + SHA-256 小写十六进制哈希，展示前缀为前 12 字符，明文格式/前缀表见[安全基线](./specs/security-baseline.md)与 ADR 0016（由 #32 形成草案（待评审））。口令使用 Argon2id PHC 字符串（参数锁定见安全基线）。审计行哈希为 SHA-256，锚点为 HMAC-SHA256（ADR 0013）。 |
| 唯一与归一化 | 邮箱、标签等归一化由 service 层负责；用户邮箱写入前归一化为小写，`users.email` 唯一约束并由数据库层 `CHECK (email = lower(email))` 拒绝非小写值（双方言形状一致），确保大小写不敏感唯一。需要“仅非空值唯一”的字段使用部分唯一索引（SQLite 与 PostgreSQL 均支持）：`tasks(idempotency_key)`、`identity_provider_bindings(provider_id, external_id)`、角色模板键。 |
| 数据库时间 | 租约/心跳过期判定必须使用数据库时间，禁止使用副本本地时钟做跨副本比较。双方言表达式由 #40/#44 封装：SQLite `CAST(unixepoch('subsec') * 1000 AS INTEGER)`，PostgreSQL `floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint`。 |
| 外键与清理 | 引用业务实体的外键使用 `ON DELETE CASCADE` 或 `SET NULL`；审计日志/锚点与副本拥有者等历史标识不设外键或使用逻辑引用，避免清理副本或环境时丢失审计与投递记录。 |

## 3. 表与列（按领域）

以下“约束/索引”仅列关键项；全部表、列、唯一约束、外键、CHECK 与索引以两份 DDL 为准，并由形状测试逐项比对。每张表都有显式主键，主键列均显式 `NOT NULL`。

### 3.1 元数据、副本、租约、outbox 与任务

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `schema_meta` | 单行 `id=1`；`schema_name`、`applied_at`。记录单初始 schema 标识。 | #40 |
| `replicas` | 副本实例登记：`id`（实例 ID，UUIDv7）、`role`（`api`/`worker`/`all`）、`internal_url`、`state`（`active`/`draining`/`left`）、`started_at`、`heartbeat_at`、`draining_at`、`left_at`、`created_at`、`updated_at`；索引 `(state, heartbeat_at)`。每 5s 心跳，15s 未更新视为失联（由 DB 时间计算）。 | #38/#44/#78 |
| `leader_leases` | 选主租约：`name` 主键（按名称唯一）、`holder_id`、单调 `term`（`>=1`）、`acquired_at`、`renewed_at`、`expires_at`（`>= renewed_at`）、`created_at`、`updated_at`；索引 `(expires_at)`。获取/续约/释放使用 `(name, holder_id, term)` 条件更新，换主时 `term` 递增；仅 `worker`/`all` 且存活副本参选（ADR 0007）。 | #44/#78 |
| `event_outbox` | 事务 outbox：`seq` 自增主键（SQLite `INTEGER PRIMARY KEY AUTOINCREMENT` ↔ PostgreSQL `BIGINT GENERATED BY DEFAULT AS IDENTITY`，全局单调、允许回滚空洞）、`id` 唯一（UUIDv7）、`topic`、`event_type`、可空 `env_id`（`REFERENCES environments(id) ON DELETE CASCADE` 预筛选提示，环境删除时一并清理其事件）、`payload`（脱敏 JSON，应用层限制 64 KiB）、`created_at`、`expires_at`（`>= created_at`）；索引 `(expires_at)`、`(topic, seq)`。 | #44/#82 |
| `event_outbox_state` | 单行 `id=1`；`pruned_through_seq`（`>=0`，默认 0，清理事务单调推进）、`updated_at`。SSE 据此判断游标截断并先发 `reset`（ADR 0009/0010）。 | #44/#82 |
| `tasks` | 数据库任务队列：`id`、`task_type`、可空 `env_id`、`state`（`queued`/`running`/`succeeded`/`failed`/`canceled`）、`priority`、`payload`、`result`、`attempts`（默认 0）、`max_attempts`（默认 3）、`available_at`、`lease_owner`、`lease_id`（围栏）、`lease_expires_at`、可空 `idempotency_key`（部分唯一索引）、`cancel_requested`/`cancel_reason`、`last_error`、`created_by`、`created_at`、`updated_at`、`started_at`、`finished_at`。约束：`state=running` 必须带完整租约三元组（`lease_owner`/`lease_id`/`lease_expires_at`），其他状态三者必须为空；索引 `(state, available_at, priority)`、`(state, lease_expires_at)`、`(env_id, state)`。认领与状态更新必须带 `(id, lease_owner, lease_id)` 条件（ADR 0015）。 | #44/#88/#99/#100 |

### 3.2 用户、会话、认证与 API Key

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `users` | `id`、`email` 唯一（归一化小写且 `CHECK (email = lower(email))`）、`display_name`、`password_hash`（Argon2id PHC 字符串；空串表示未设置本地口令，SSO 用户本地登录拒绝）、`session_generation`（默认 1，改密/重置/停用/TOTP 变更时递增失效旧会话，见 ADR 0016）、`is_active` 0/1、`avatar_key`（相对存储键）、`last_login_at`、`password_changed_at`、`created_at`、`updated_at`、`deleted_at`（软删除保留审计关联）。**无 `phone` 列**：v0.1.0 个人资料 API 不接受 `phone`（未知字段 422 `unknown_field`），新增需按 ADR 0002 同步 schema 与文档。 | #49/#68/#53/#125/#66 |
| `user_sessions` | 服务端不透明会话：`id`、`user_id`（CASCADE）、`token_hash` 唯一（`cnxs_` 令牌的 SHA-256 hex）、`generation`（创建时会话代际快照）、`created_at`、`expires_at`、`last_seen_at`（创建时写 `created_at`；空闲判断用 `COALESCE(last_seen_at, created_at)`）、`revoked_at`、`revoked_reason`（常量原因见安全基线 2.2）；索引 `(user_id)`、`(expires_at)`。默认绝对 12h/空闲 60m；Web Cookie 为 `__Host-containix_session`（HttpOnly/Secure/SameSite=Lax，ADR 0004/0016），不存 JWT refresh。 | #49/#66/#54/#50 |
| `user_totp` | 每用户一行：`user_id` 主键/外键 CASCADE、`secret_encrypted` 加密信封、`enabled` 0/1、`confirmed_at`、`last_used_at`（已接受 TOTP 步边界，条件更新拒绝重放）、`created_at`、`updated_at`。**#51 已落地**：`secret_encrypted` 为 #41 v1 信封（20 字节随机 secret，base32 无填充展示，上下文 `containix:v1:user_totp.secret_encrypted:<user_id>`），setup 返回一次 secret/URI/二维码并覆盖未确认待定行（清空 `confirmed_at`/`last_used_at`），已启用重复 setup 409；enable 置 `enabled=1`/`confirmed_at` 并写 `last_used_at=step*30000`；disable 删除行；管理员解绑删除行并递增代际/吊销会话（`totp_admin_reset`）。 | #54/#41/#51 |
| `auth_challenges` | 一次性预认证挑战：`id`、`user_id`、`purpose`（`mfa_login`/`password_reset`）、`token_hash` 唯一、`attempts`（最多 5 次）、`expires_at`（`mfa_login` 5 分钟）、`consumed_at`、`created_at`；索引 `(user_id, purpose)`、`(expires_at)`。失败尝试条件更新原子递增 `attempts`、成功条件更新原子消费（一次性，防并发）。**`password_reset` 仅 schema 保留、v0.1.0 未启用**：无公开自助密码重置端点/页面/投递，service 不创建/不消费该 purpose。**#51 已落地** `mfa_login` 消费：`POST /api/v1/auth/verify-mfa` 先校验未消费/未过期/`attempts<5` 与用户状态/`password_changed_at`，TOTP 错误或重放不消耗挑战但条件更新原子递增 `attempts`（影响 0 行拒绝，5 次后失效），仅正确且通过 `user_totp.last_used_at` 重放检查后才条件置 `consumed_at`（影响 1 行）并同事务创建会话。 | #49/#54/#51 |
| `api_keys` | API Key：`id`、`scope`（`personal`/`team`）、`owner_user_id`、可空 `team_id`、`name`、`token_prefix`（明文前 12 字符）、`token_hash` 唯一（`cnx_` 令牌 SHA-256 hex）、`permissions`（JSON 表达式数组；个人密钥空=不收窄、非空为上限；团队密钥非空且不得超过签发人团队权限并排除平台专属动作）、`expires_at`（service 默认 90 天、最长 365 天）、`last_used_at`（每 60s 至多写一次）、`revoked_at`、`revoked_reason`、`created_at`、`updated_at`。CHECK 保证 `scope=personal` 时 `team_id IS NULL`、`scope=team` 时 `team_id IS NOT NULL`；索引 `(owner_user_id)`、`(team_id)`。明文仅在创建响应返回一次，读取/列表接口不得返回；吊销保留历史行（`revoked_reason=user_revoked`）；团队删除先软删除团队并吊销团队密钥（`team_deleted`）保留历史行（ADR 0016）；#63 已落地 service/认证/限流与三条 `/api/v1/apikeys` 路由，不改 schema。 | #32/#33/#63/#64 |

### 3.3 团队、角色、环境授权、对象归属与共享

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `teams` | `id`、`name` 唯一、`description`、`created_at`、`updated_at`、`deleted_at`（软删除；删除事务先吊销该团队全部团队 API Key 并保留历史行，再标记 `deleted_at`）。 | #56/#57 |
| `team_members` | 复合主键 `(team_id, user_id)`；`role`（`owner`/`member`）、`source`（`manual`/`identity`/`scim`）、可空 `identity_provider_id`（`REFERENCES identity_providers(id) ON DELETE CASCADE`，用于身份源删除时回收同步成员关系）、`created_at`、`updated_at`；CHECK 要求非手工成员必须带 `identity_provider_id`；索引 `(user_id)`、`(identity_provider_id)`。最后一个 owner 保护由 service 事务校验。 | #56/#125/#129 |
| `roles` | `id`、可空 `team_id`（NULL 为平台/内置角色；团队自定义角色带团队）、`template_key`、`name`、`description`、`is_builtin`、`created_at`、`updated_at`。部分唯一索引 `roles_builtin_key_uq(template_key) WHERE team_id IS NULL` 与 `roles_team_key_uq(team_id, template_key) WHERE team_id IS NOT NULL`。 | #57/#54 |
| `role_permissions` | 权限表达式集合：复合主键 `(role_id, permission)`，`role_id` CASCADE。`permission` 为 `resource:action` 或 `*`；`*` 仅限内置 `platform_admin`；权限目录与 6 个角色模板由 #32 形成草案（待评审，见[安全基线](./specs/security-baseline.md)、ADR 0017），已由 #57 在 `internal/authz` 作为静态目录校验实现（无权限表、无 schema 变更），不另设权限目录表。 | #57/#32 |
| `user_roles` | 用户角色分配：复合主键 `(user_id, role_id)`，`assigned_by`、`created_at`；索引 `(role_id)`。防提权与最后平台管理员保护在 service 事务内校验（#53 已落地：PostgreSQL advisory lock + 行锁、SQLite `BEGIN IMMEDIATE`，最后活跃平台管理员不可停用/软删除/移除角色 409 `last_platform_admin`）。 | #53/#57 |
| `environment_grants` | 环境授权边：`id`、`env_id`（CASCADE）、`subject_type`（`user`/`team`）、`subject_id`、`permission`（环境授权级别表达式 `environment:read`/`environment:use`/`environment:manage`，级别递增隐含，见安全基线 5.3 与 ADR 0017）、`granted_by`、`created_at`、`updated_at`；唯一 `(env_id, subject_type, subject_id, permission)`；索引 `(subject_type, subject_id)`。 | #55/#72 |
| `environment_grant_exceptions` | 限时例外：`id`、`env_id`、`subject_type`/`subject_id`、`permission`、`reason`（必填）、`expires_at`、`granted_by`、`revoked_at`、`revoked_by`、`created_at`、`updated_at`；索引 `(env_id, expires_at)`、`(subject_type, subject_id, expires_at)`。有效例外要求 `revoked_at IS NULL AND expires_at > now`。 | #55/#72 |
| `environment_tags` | 环境标签（**仅批量授权操作选择器，不是运行时授权事实源**）：复合主键 `(env_id, tag)`、`created_at`；索引 `(tag)`。`POST /api/v1/environments/{envId}/grants/batch` 等批量操作按标签匹配环境并物化/撤销 `environment_grants` 行；运行时授权只读 `environment_grants` 与有效期内 `environment_grant_exceptions`（ADR 0017、安全基线 5.2/5.3）。 | #55/#72 |
| `object_ownership` | 对象归属唯一事实源：复合主键 `(env_id, object_kind, object_id)`；`object_kind`（`container`/`image`/`volume`/`network`/`config`/`secret`/`service`/`stack`）、`owner_type`（`user`/`team`）、`owner_id`、`claimed_by`、`claimed_at`、`last_seen_at`、`created_at`、`updated_at`；索引 `(owner_type, owner_id)`。服务端剥离 `containix.*`/`com.docker.compose.*` 标签，归属不以标签为准（AUTH-08）；对象列表/详情不按归属额外隐藏，对象级操作校验归属/共享（ADR 0017）。 | #66/#92 |
| `object_shares` | 对象共享（仅引用权）：`id`、`env_id`、`object_kind`、`object_id`、`grantee_type`（`user`/`team`）、`grantee_id`、`permission` 仅允许 `reference`、`granted_by`、`created_at`；复合外键 `(env_id, object_kind, object_id)` 指向 `object_ownership` 并 CASCADE；唯一 `(env_id, object_kind, object_id, grantee_type, grantee_id)`；索引 `(grantee_type, grantee_id)`。 | #66 |

**实现注记（#59 已落地，无 schema 变更）**：`internal/authzadmin` 以本组表为事实源实现团队/成员/角色/环境授权/标签/例外/对象归属共享 service 与 API：平台内置模板角色在服务构造时幂等物化、团队内置模板角色在创建团队时同事务物化；团队成员治理同时维护 `team_members.role`（`owner`/`member`）与 `user_roles` 团队角色分配，最后团队 owner 由事务内团队行锁保护，分配前校验团队角色定义完整性（损坏/注入 `*` 返回 422 `invalid_role_definition` + 拒绝审计）；团队详情强 ETag 覆盖团队行、成员与团队角色全量状态，无变化团队/角色 PATCH 不更新时间戳/ETag 且不写审计；团队软删除（`teams.deleted_at`）同事务通过注入的 #63 `identity.Service.RevokeTeamAPIKeysWithAuditTx`（`TeamAPIKeyRevoker`/`WithTeamAPIKeyRevoker`）吊销团队 `api_keys`（`revoked_reason=team_deleted`、保留历史行、逐密钥恰好一条 `auth.api_key.batch_revoked` 审计、失败整体回滚 503、共享 `audit.Writer.Commit` 计成功），清理 `team_members`、`roles`（级联 `role_permissions`/`user_roles`）、团队 `environment_grants`/`environment_grant_exceptions` 与团队受让方 `object_shares`（对象归属行保留供对账/审计，平台管理者可转移）；`environment_tags` 仅由 `PUT /environments/{envId}/tags` 与标签批量授权写入/选择，运行时授权只读 `environment_grants` 与有效例外；限时例外 DELETE 为软撤销（写 `revoked_at`/`revoked_by`）；对象归属只读 `object_ownership`，`object_shares.permission` 恒为 `reference`，API 对象种类限定六类 `container`/`image`/`volume`/`network`/`config`/`secret`（schema 的 `service`/`stack` 留给后续领域），共享 HTTP 路由仅注册六类规范字面量路径；服务端提供 `IsReservedObjectLabel`/`IsReservedLabel`/`StripReservedLabels`/`StripReservedNested`/`StripReservedJSON` 剥离命名空间根与 `containix.*`/`com.docker.compose.*`（任意位置空白/控制/零宽/BOM 与 JSON 转义键规范化、任意 typed map/slice 递归并保持类型/不修改输入）；本 schema 无引用计数表/列，撤回共享仅删除共享行、不拆除既有引用（对象同步/对账 worker 与领域引用计数属 M4）。

### 3.4 环境、节点、Agent 与升级

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `environments` | `id`、`name`、`kind`（`docker`/`kubernetes`）、`mode`（`agent`/`socket`/`tcp`）、`endpoint`、`description`、可空 `kubeconfig_encrypted`（加密信封，仅接受内联 `*-data` 凭证的 kubeconfig，拒绝 `exec`/`auth-provider`/`tokenFile` 与路径证书）、`created_by`、`created_at`、`updated_at`、`last_test_at`、`last_test_ok`、`last_test_error`、`deleted_at`；索引 `(kind)`。 | #71/#107 |
| `environment_security_policies` | 每环境一行（`env_id` 主键 CASCADE）：七个正向 `allow_*` 标志均默认 1 并约束新动作——`allow_privileged`、`allow_host_mounts`、`allow_host_network`、`allow_host_pid`、`allow_devices`、`allow_volume_delete`、`allow_node_file_write`；`created_at`、`updated_at`。`allow_devices` 为兼容保留字段，不再产生设备直通效果；`allow_node_file_write` 对平台管理员同样生效（ENV-03/FILE-02）。 | #72/#142 |
| `environment_enrollment` | 每环境一行（`env_id` 主键 CASCADE）：`secret_encrypted`、`secret_version`（默认 1，轮换递增）、`rotated_at`、`created_at`、`updated_at`。轮换使旧入网凭据与旧 join token 失效；明文仅在创建/轮换等有权限的管理操作响应中返回，读取/列表接口不得返回。 | #77 |
| `environment_file_roots` | 节点文件根：复合主键 `(env_id, root_path)`、`created_at`；`root_path` 是管理员配置的**节点本地路径**，不属于共享存储对象键（“数据库不存宿主绝对路径”仅约束共享存储对象键/产物键）；仅管理员可配置，审计不得记录宿主绝对路径（FILE-01）。 | #142 |
| `nodes` | 节点登记（Agent 节点及受管节点视图）：`id`、`env_id`（CASCADE）、`name`、`kind`（`agent`/`swarm`/`docker`）、`status`（`pending`/`online`/`offline`/`revoked`）、`agent_version`、`protocol_version`（十进制字符串 `"1"`）、`capabilities`（JSON 数组，v1 已知能力名按字典序 `docker`/`files`/`kubernetes`/`tcp`，见 [Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md)）、`capabilities_updated_at`、`upgrade_supported` 0/1、`last_seen_at`、`registered_at`、`revoked_at`、`revoked_reason`、`created_at`、`updated_at`；索引 `(env_id, status)`。 | #77/#79/#35 |
| `node_tags` | 升级选择用节点标签：复合主键 `(node_id, tag)`、`created_at`；索引 `(tag)`。 | #79/#145 |
| `node_credentials` | 节点级凭据：`id`、`node_id`、`env_id`（均 CASCADE，绑定 `(node_id, environment_id)`）、`token_prefix`、`token_hash` 唯一、`version`（轮换递增）、`expires_at`、`revoked_at`、`revoked_reason`、`last_used_at`、`created_at`、`updated_at`；索引 `(node_id)`、`(env_id)`。 | #77/#35 |
| `agent_registrations` | Agent 注册记录：`id`（每次成功注册生成的 UUIDv7，同时作为控制面 `registered.session_id`，不另设列）、`node_id`、`env_id`、可空 `credential_id`（`ON DELETE SET NULL`）、`agent_version`、`protocol_version`（`"1"`）、`capabilities`（规范化 JSON 数组）、`registered_at`、`created_at`；索引 `(node_id, registered_at)`。当前状态快照在 `nodes`，本表保留注册历史（每次成功升级/注册一行）。 | #77/#81 |
| `agent_ownership` | 归属租约，以节点为键：`node_id` 主键（CASCADE）、`owner_id`（持有副本 ID）、`lease_id`（围栏标识，换主/续租按 `(node_id, owner_id, lease_id)` 条件更新）、`acquired_at`、`renewed_at`、`lease_expires_at`（`>= renewed_at`）、`created_at`、`updated_at`；索引 `(owner_id)`、`(lease_expires_at)`。默认 TTL 30s/续约 10s，单节点单有效持有者（ADR 0011）。 | #44/#78 |
| `agent_upgrade_batches` | 批量升级计划：`id`、`env_id`、`target_version`、`selector`（JSON：显式节点/标签/版本区间并集）、`state`（`planned`/`canary`/`rolling`/`completed`/`rolled_back`/`canceled`/`failed`）、`paused` 0/1、`created_by`、`started_at`、`completed_at`、`created_at`、`updated_at`；索引 `(env_id, created_at)`。 | #145/#146 |
| `agent_upgrade_nodes` | 计划内每节点状态：复合主键 `(batch_id, node_id)`、`state`（`pending`/`upgrading`/`succeeded`/`failed`/`skipped`/`rolled_back`）、`from_version`、`to_version`、`attempts`、`last_error`、`updated_at`、`finished_at`；索引 `(node_id, state)`。 | #145/#146 |

### 3.5 Stacks、部署 saga、端口、镜像扫描与 Helm

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `stacks` | 堆栈定义：`id`、`env_id`、可空 `team_id`（`ON DELETE SET NULL`）、`name`、`project_name`、`deployment_mode`（`standalone`/`swarm`）、`compose_content`、`env_content`、可空 `template_key`、`status`（`idle`/`deploying`/`running`/`failed`/`stopped`/`deleting`）、`created_by`、`last_deployed_at`、`created_at`、`updated_at`；唯一 `(env_id, project_name)`；索引 `(team_id)`。兼容字段 `git_url`、`git_branch`、`git_auth` 保留为可空列：写路径在落库前 422 `GIT_SOURCE_DEFERRED`，只读回显；`git_auth` 仅存加密信封（#31 定稿，DKR-07）。 | #99 |
| `stack_resources` | 堆栈与 Docker 资源映射：`id`、`stack_id`（CASCADE）、`resource_kind`（`container`/`service`/`network`/`volume`/`config`/`secret`）、`resource_name`、`external_id`、`state`（`pending`/`created`/`running`/`removed`/`failed`）、`created_at`、`updated_at`；唯一 `(stack_id, resource_kind, resource_name)`。 | #100/#101 |
| `deployment_sagas` | 部署/重部署/启停/删除/回滚 saga：`id`、`stack_id`、`env_id`（均 CASCADE）、可空 `task_id`（`ON DELETE SET NULL`，由任务租约提供围栏与恢复）、`operation`（`deploy`/`redeploy`/`start`/`stop`/`delete`/`rollback`）、`status`（`pending`/`running`/`compensating`/`succeeded`/`failed`/`canceled`/`unknown`）、`current_step`、`total_steps`、`state`（JSON）、`error_code`、`error_message`、`actor_user_id`、`request_id`、`started_at`、`finished_at`、`created_at`、`updated_at`；索引 `(stack_id, created_at)`、`(status)`。 | #100/#101 |
| `deployment_saga_steps` | Saga 日志/补偿步骤：`id`、`saga_id`（CASCADE）、`step_no`（`>=1`）、`direction`（`forward`/`compensate`）、`step_name`、`status`（`pending`/`running`/`succeeded`/`failed`/`skipped`/`compensated`）、`attempts`、`input`/`output`（JSON）、`error`、`started_at`、`finished_at`、`created_at`、`updated_at`；唯一 `(saga_id, step_no, direction)`。 | #100 |
| `port_claims` | 端口预占与按堆栈对账：`id`、`env_id`、`stack_id`（均 CASCADE）、`host_ip`（默认 `0.0.0.0`）、`protocol`（`tcp`/`udp`）、`port`（1..65535）、`service_name`、`created_at`；唯一 `(env_id, host_ip, protocol, port)`；索引 `(stack_id)`。 | #100/#101 |
| `scan_policies` | 每环境一行（`env_id` 主键 CASCADE）：`enabled`（默认 0）、`block_severity`（`low`/`medium`/`high`/`critical`，默认 `critical`）、`block_only_fixable`、`block_on_missing`（默认 0）、`updated_by`、`created_at`、`updated_at`。覆盖率与阻断判定不落表，按扫描结果实时计算（SCAN-02）。 | #105/#106 |
| `scan_results` | 扫描运行/结果摘要：`id`、`env_id`、可空 `task_id`（`SET NULL`）、`image_ref`、`image_id`、`image_digest`、`scanner`、`scanner_version`、`db_version`、`db_updated_at`、`status`（`queued`/`running`/`succeeded`/`failed`）、`error_code`、`error_message`、`summary`（JSON 计数）、`started_at`、`finished_at`、`created_at`、`updated_at`；索引 `(env_id, image_ref, finished_at)`、`(status, finished_at)`、`(task_id)`。失败行不产出零漏洞；保留最新成功 + 30 天由清理任务按 `finished_at` 处理。 | #103/#104 |
| `scan_findings` | 单次成功扫描的漏洞明细：`id`、`scan_id`（CASCADE）、`vulnerability_id`、`package_name`、`installed_version`、`fixed_version`、`severity`（`unknown`/`low`/`medium`/`high`/`critical`）、`fixable` 0/1、`target`、`title`、`description`、`created_at`；唯一 `(scan_id, vulnerability_id, package_name, target)`。 | #103/#104 |
| `helm_repos` | Helm 仓库配置与加密凭据：`id`、`env_id`（CASCADE）、`name`、`url`、`username`、可空 `secret_encrypted`、`created_at`、`updated_at`；唯一 `(env_id, name)`。chart 索引缓存不落库。 | #118/#119 |

### 3.6 审计哈希链、锚点、保留、导出与转发

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `audit_chains` | 每副本独立审计链注册：`chain_id` 主键、`replica_id`、`last_seq`（默认 0，已追加到的序号）、`pruned_through_seq`（默认 0，保留期裁剪水位）、`created_at`、`updated_at`；CHECK `pruned_through_seq <= last_seq`；索引 `(replica_id)`。 | #66/#133 |
| `audit_logs` | 审计行：`id`、`chain_id`（外键 `ON DELETE RESTRICT`）、`chain_seq`（`>=1`，链内唯一 `(chain_id, chain_seq)`）、`prev_hash`、`row_hash`、`occurred_at`、`created_at`、`action`、`severity`（`debug`/`info`/`warning`/`error`/`critical`）、`outcome`（`success`/`failure`/`denied`/`error`）、`actor_type`（`user`/`api_key`/`agent`/`system`/`anonymous`）、`actor_id`、`team_id`、`env_id`、`resource_type`、`resource_id`、`details`（脱敏 JSON）、`request_id`；索引覆盖时间、动作、团队、环境、主体与资源。`team_id`/`env_id` 为逻辑引用以便保留期裁剪与实体删除后仍可审计；写入与业务变更同事务（fail-closed）。 | #66/#133/#134 |
| `audit_anchors` | 锚点与裁剪标记：`id`、`chain_id`（RESTRICT）、`kind`（`anchor`/`prune`）、`from_seq`/`to_seq`（`1 <= from_seq <= to_seq`）、`head_hash`、`key_id`、`mac`、`prev_mac`、`created_at`；唯一 `(chain_id, kind, from_seq, to_seq)`；索引 `(chain_id, to_seq, created_at)`。锚点覆盖连续段；`prune` 标记记录被裁段边界哈希并用于把合法缺口判为已裁剪；不存密钥材料。 | #133/#134 |
| `audit_retention_rules` | 分级保留规则：`id`、`name`、可空 `team_id`（逻辑引用，保留团队范围不变成全局规则）、`action_prefix`、可空 `severity`、`priority`、`retention_days`（1..3650）、`enabled`、`created_by`、`created_at`、`updated_at`；索引 `(priority)`、`(team_id)`。按优先级求值；`POST /audit/cleanup {days}` 的兼容 `days` 作为本次默认桶，不新增列。 | #134 |
| `audit_exports` | 批量导出：`id`、`requested_by`、`format`（`csv`/`json`/`ndjson`）、`filter`（JSON）、`status`（`queued`/`running`/`succeeded`/`failed`/`canceled`/`expired`）、可空 `task_id`、`artifact_key`（相对存储键）、`artifact_size_bytes`、`row_count`、`manifest`（分块哈希与签名清单 JSON）、`error_code`、`error_message`、`expires_at`（默认 7 天）、`created_at`、`updated_at`、`started_at`、`finished_at`；索引 `(requested_by, created_at)`、`(status, expires_at)`。 | #131 |
| `audit_forwarders` | 审计转发器：`id`、`name`、`kind`（`syslog`/`webhook`）、`config`（JSON；Syslog 仅 UDP/TCP，TLS 延期；`allow_private_target` 布尔默认 false，仅解锁 RFC1918/回环/ULA-非元数据，元数据/链路本地/保留地址任何配置下拒绝；置 true 或测试发送写强制审计）、可空 `secret_encrypted`（Webhook HMAC 密钥等）、`enabled`、`created_by`、`created_at`、`updated_at`；索引 `(kind, enabled)`。 | #132 |
| `audit_forwarder_deliveries` | 审计转发独立 outbox/投递：`id`、`forwarder_id`（CASCADE）、`audit_log_id`（逻辑引用，审计行裁剪后仍保留投递记录）、`dedupe_key` 唯一、`payload`（脱敏 JSON）、`status`（`pending`/`delivering`/`succeeded`/`dead`/`canceled`）、`attempts`、`next_attempt_at`、`lease_owner`/`lease_id`/`lease_expires_at`（`status=delivering` 时全非空，否则全空）、`last_error`、`created_at`、`updated_at`、`delivered_at`、`dead_at`；索引 `(forwarder_id, status, next_attempt_at)`、`(status, next_attempt_at)`、`(audit_log_id)`。死信可查可重放；失败不阻塞审计主路径（AUD-03）。 | #132 |

### 3.7 企业身份源

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `identity_providers` | 四类身份源共享 CRUD：`id`、`kind`（`oidc`/`ldap`/`saml`/`scim`）、`name`、`enabled`（默认 0）、`config`（JSON 非秘密配置）、可空 `secret_encrypted`、`jit_provisioning` 0/1、可空 `default_team_id`（`SET NULL`）、`last_test_at`、`last_test_ok`、`last_test_error`、`created_by`、`created_at`、`updated_at`；索引 `(kind, enabled)`。 | #125 |
| `identity_provider_bindings` | 外部主体绑定（只读视图来源）：`id`、`provider_id`（CASCADE）、`user_id`（CASCADE）、`external_subject`、`external_id`、`external_username`、`external_email`、`source`（`login`/`scim`/`sync`/`admin`）、`last_seen_at`、`created_at`、`updated_at`；唯一 `(provider_id, external_subject)`、`(provider_id, user_id)`；部分唯一索引 `(provider_id, external_id) WHERE external_id <> ''`；索引 `(user_id)`。不按邮箱自动绑定。 | #125/#129 |
| `identity_groups` | 身份源外部组：`id`、`provider_id`（CASCADE）、`external_id`、`name`、`created_at`、`updated_at`；唯一 `(provider_id, external_id)`。 | #127/#129 |
| `identity_group_team_mappings` | 组到团队映射（只写团队成员）：复合主键 `(group_id, team_id)`、`created_at`；索引 `(team_id)`。 | #127/#129 |
| `identity_group_members` | 外部组成员快照：复合主键 `(group_id, member_external_id)`、`created_at`；索引 `(member_external_id)`。 | #127/#129 |
| `scim_tokens` | SCIM 独立 bearer token：`id`、`provider_id`（CASCADE）、`token_prefix`、`token_hash` 唯一、`last_used_at`、`revoked_at`、`created_at`、`updated_at`；索引 `(provider_id)`。轮换/撤销即时失效，历史行保留。 | #129 |
| `oidc_auth_states` | OIDC 登录事务（state/nonce/PKCE）：`id`、`provider_id`、`state_hash` 唯一、`nonce`、`code_verifier_encrypted`（#41 信封加密保存 PKCE verifier，库内不存明文；加解密由 #41 承接）、`redirect_uri`、`return_to`（写入/消费按安全基线 2.3 校验：单前导 `/` 同源相对路径，拒绝 `//host`/反斜杠/控制字符/绝对 URI）、`expires_at`、`consumed_at`、`created_at`；索引 `(provider_id, expires_at)`、`(expires_at)`。短期、一次性消费，过期由清理任务回收。 | #126 |
| `saml_auth_requests` | SAML SP 发起请求事务：`id`、`provider_id`、`relay_state_hash` 唯一、`request_id`、`return_to`（同 OIDC 校验规则）、`expires_at`、`consumed_at`、`created_at`；索引 `(provider_id, expires_at)`。 | #128 |
| `saml_assertion_replays` | SAML 断言重放去重：`id`、`provider_id`、`assertion_id`、`not_on_or_after`、`created_at`；唯一 `(provider_id, assertion_id)`；索引 `(not_on_or_after)`。跨副本一致防重放。 | #128 |
| `sso_exchange_codes` | OIDC/SAML 回调一次性兑换码：`id`、`provider_id`、`user_id`（CASCADE）、`code_hash` 唯一、`expires_at`、`consumed_at`、`created_at`；索引 `(expires_at)`。兑换后建立本地会话。 | #126/#128 |
| `identity_sync_runs` | LDAP/SCIM 等同步运行记录：`id`、`provider_id`（CASCADE）、`mode`（`full`/`incremental`）、`status`（`running`/`succeeded`/`failed`）、`stats`（JSON）、`error`、`started_at`、`finished_at`、`created_at`；索引 `(provider_id, started_at)`。 | #127/#129 |

### 3.8 通知通道与投递

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `notification_channels` | 通知通道：`id`、`name`、`kind`（`webhook`/`smtp`/`sendmail`/`resend`）、`config`（JSON）、可空 `secret_encrypted`、`enabled`、`allow_private_target`（默认 0；置 1 仅解锁 RFC1918/回环/ULA-非元数据，元数据/链路本地/保留地址任何配置下拒绝；置 1 或测试发送写强制审计）、`last_test_at`、`last_test_ok`、`last_test_error`、`created_by`、`created_at`、`updated_at`；索引 `(kind, enabled)`。 | #136/#137/#138 |
| `notification_deliveries` | 通知独立 outbox/投递：`id`、`channel_id`（CASCADE）、`source_event`（`stack_deploy`/`image_pull`/`image_build`/`agent_upgrade`/`quota`）、`source_id`、`dedupe_key` 唯一（终态/去重窗口）、`payload`（JSON）、`status`（`pending`/`delivering`/`succeeded`/`dead`/`suppressed`/`canceled`）、`attempts`、`next_attempt_at`、`lease_owner`/`lease_id`/`lease_expires_at`（`status=delivering` 时全非空，否则全空）、`last_error`、`created_at`、`updated_at`、`delivered_at`、`dead_at`；索引 `(channel_id, status, next_attempt_at)`、`(status, next_attempt_at)`。死信只读不重放；至少一次交付按 `dedupe_key` 幂等（NTF-02）。 | #136 |
| `notification_suppressions` | 每通道抑制名单：复合主键 `(channel_id, recipient)`、`reason`、`created_at`、`updated_at`。 | #136/#139 |

### 3.9 团队配额与预留

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `team_quotas` | 每团队四维上限：`team_id` 主键（CASCADE）；`managed_targets`、`replicas`、`cpu_millis`、`memory_bytes` 均可空（`NULL` 不限、`0` 禁止新增、负数被 CHECK 拒绝）；`updated_by`、`created_at`、`updated_at`。 | #140 |
| `team_quota_usage` | 团队配额占用快照：`team_id` 主键（CASCADE）；四个 `used` 维度均 `NOT NULL DEFAULT 0 CHECK >= 0`；`computed_at`、`created_at`、`updated_at`。对账 worker 刷新；配额判定在事务内结合当前快照与 `quota_reservations` 的 `pending` 预留串行化。 | #140 |
| `quota_reservations` | 配额预留/补偿：`id`、`team_id`、`env_id`（均 CASCADE）、`source_kind`（`container`/`service`/`stack`）、`source_id`、`idempotency_key`、`state`（`pending`/`committed`/`released`/`failed`/`expired`）、四个预留维度列（`>=0`）、`expires_at`、`settled_at`、`created_at`、`updated_at`；唯一 `(team_id, idempotency_key)`；索引 `(team_id, state)`、`(state, expires_at)`。仅覆盖 Docker Standalone/Swarm/Stacks，不覆盖 K8s/Helm；无阈值预警表。 | #140 |

### 3.10 系统设置、偏好与兼容字段

| 表 | 用途与关键列/约束/索引 | 承接 |
| --- | --- | --- |
| `system_settings` | 单行 JSON 文档：`id=1`、`version`（默认 1，条件写 `WHERE version = ?` 冲突 409）、`document`（JSON：`modules.*`、`security.*`（含 `registration_enabled`、`single_session`、`otp_enabled`；`otp_enabled=false` 时 TOTP 自助端点 403 `FEATURE_DISABLED` 且登录不要求 TOTP，见安全基线 3.2）、`agent`、`theme`、`login`、`system_name`、品牌/登录背景相对键等）、`updated_by`、`created_at`、`updated_at`。`GET /settings/public` 的 6 字段白名单与 `modules.*` fail-closed 由 service 解析生成，不另设表；`modules.*` 是唯一运营门控，无许可/capability 表。**#68 已落地 service（`internal/settings`，无 schema 变更）**：读取缺失行返回默认文档模式（`version=1`，GET 不写库）；`PATCH /api/v1/settings` 在写事务内按 `WHERE id = 1 AND version = ?` 条件更新，缺失行先以默认文档初始化，缺失 `If-Match` 返回 428、非法/弱/`*`/多值 412、合法但不匹配或并发条件写 0 行返回 409 `VERSION_CONFLICT` + `data.current_version`，成功递增 `version` 并返回强 ETag；完整文档默认值按 ADR 0016 fail-closed：`system_name=Containix`、`logo_path=""`、`default_locale=en`、顶层 `registration_enabled=false` 且与 `security.registration_enabled=false` 同步、`theme={primary_light:"",primary_dark:"",radius:6}`、`login={title:"",subtitle:"",footer:"",background_path:""}`、`security={registration_enabled:false,single_session:false,otp_enabled:false}`、`agent={}`（保留对象）、`modules.*` 八项全部 `false`；字段缺失兼容旧文档沿用默认，但显式 JSON `null`/非法类型/未知字段/未知模块键按损坏文档 fail-closed（GET/PATCH 500、ModuleGate 关闭；`Settings` 提供者报错）；服务层校验未知/只读字段、模块键、locale（`en`/`zh-CN`）、颜色成对 6 位 hex、圆角 0..32 与长度/控制字符；`settings.Service` 同时实现 `identity.SecuritySettingsProvider`，组合根通过 `identity.WithSecuritySettingsProvider` 注入认证服务（缺失行默认全关；读取失败/损坏文档与 settings 同源 fail-closed 503）；公开读取只投影 6 字段白名单，`logo_url` 由 `logo_path` 的安全相对键推导，不返回 `logo_path`/`login.background_path`/`modules`/`security`/`agent`/`updated_by`；`logo_path` 与 `login.background_path` 仅由 M6 上传端点变更（PATCH 返回 422 `not_allowed`）；`settings.Service.Enabled` 实现 `httpx.ModuleGate`，缺失行/读取失败/损坏文档/未知模块一律 fail-closed（网关在认证/限流前返回与未注册路由一致的 404）；成功更新经可注入 `AuditRecorder`（`store.Tx` 同事务、失败回滚）记录 `settings.update` 强制审计（actor/request_id/route/outcome/resource/reason/changes 字段路径脱敏），#66 合入 `internal/audit` 后在 `internal/app.NewWithStore` 的 `settings.NewService(..., settings.WithAuditRecorder(...))` 接线。 | #68/#121/#123 |
| `user_preferences` | 每用户偏好：`user_id` 主键（CASCADE）、可空 `active_environment_id`（`SET NULL`，活动环境）、`locale`、`created_at`、`updated_at`。 | #71/#34 |
| 兼容字段 | `stacks.git_url`/`git_branch`/`git_auth` 保留列但只读（写前端 422 `GIT_SOURCE_DEFERRED`）；`environment_security_policies.allow_devices` 保留列默认 1 但无实际直通效果；审计清理 `days` 兼容参数不落列。上述已回写[功能-页面-API 对齐矩阵](./specs/feature-page-api-matrix.md)兼容表。 | #31/#33 |

## 4. 与 #30 非功能决策的对应

| 决策 | schema 落点 |
| --- | --- |
| NF-02 选主与数据库租约 | `leader_leases(name, holder_id, term, acquired_at, renewed_at, expires_at)` + `(name, holder_id, term)` 条件更新；`replicas` 记录实例、角色、`internal_url`、心跳与状态；时间比较用数据库时间。 |
| NF-03 SQLite 单进程 fail-closed | 无额外表；数据目录、锁文件与 PRAGMA 由 #38/#40 在数据库外实现；SQLite 单进程复用 `tasks`/`leader_leases`/`agent_ownership` 的本地事务语义。 |
| NF-04 事务 outbox 与 LISTEN/NOTIFY | `event_outbox` 与领域变更同事务；全局 `seq` 自增允许空洞；`event_outbox_state.pruned_through_seq` 随清理事务单调推进。PG `pg_notify` 仅唤醒提示，不落表、不影响提交。 |
| NF-05 SSE 游标与截断 | 游标编码 `event_outbox.seq`；低于 `pruned_through_seq` 触发 `reset`。 |
| NF-06 Agent 归属、转发与排空 | `agent_ownership` 以 `node_id` 主键保证单节点单持有者，`lease_id` 围栏与 `lease_expires_at`；`replicas` 提供存活持有者判定；排空更新 `replicas.state` 并按条件释放归属租约。 |
| NF-07 限流范围 | **有意不落库**：按副本本地内存令牌桶（ADR 0012），schema 不建计数表/限流表。 |
| NF-08 审计哈希链与锚点 | `audit_chains`（`chain_id`/`replica_id`/`last_seq`/`pruned_through_seq`）、`audit_logs`（`chain_id`/`chain_seq`/`prev_hash`/`row_hash`）、`audit_anchors`（连续 `from_seq..to_seq`、`head_hash`、`key_id`、`mac`、`prev_mac`、`kind=prune`）；签名密钥不落库。 |
| NF-09 共享存储与写探测 | 仅存相对对象键（`users.avatar_key`、`system_settings.document` 品牌/登录路径、`audit_exports.artifact_key`）；共享存储不存宿主绝对路径/BLOB；`environment_file_roots.root_path` 是管理员配置的节点本地路径，不适用共享存储对象键规则；写探测无表。 |
| NF-10 任务队列与 worker | `tasks` 保存状态、尝试/最大尝试、可用时间、`lease_owner`/`lease_id`/`lease_expires_at` 围栏、可空唯一 `idempotency_key`、取消标记；`(state, available_at, priority)` 支持认领；状态更新按围栏条件保护。 |
| 投递隔离 | `audit_forwarder_deliveries` 与 `notification_deliveries` 为独立投递表，均含唯一 `dedupe_key`、状态、重试时间与租约围栏；与事件 outbox 解耦。 |

## 5. 旧模型不变量对照清单

| 项 | 旧模型 / 既有要求 | 处置 | 新落点与理由 |
| --- | --- | --- | --- |
| 主键与时间 | UUIDv7 主键、UTC 毫秒时间戳 | 保留 | 全部业务表 `TEXT` UUIDv7 与整数毫秒时间；SQLite `INTEGER`/PG `BIGINT` 同族。 |
| 用户会话与吊销 | 会话、会话代际、吊销原因、单会话策略 | 改版 | 旧 JWT access/refresh 放弃（ADR 0004），改为 `user_sessions` 不透明会话 + `users.session_generation` + `revoked_reason`；Cookie/CSRF 与重校验由 #54/#50 落地，规则见 ADR 0016 与安全基线。 |
| API Key | 只存前缀与哈希，明文仅在创建等有权限管理操作响应中返回，读取/列表不返回；个人/团队密钥与历史 | 保留 | `api_keys(token_prefix, token_hash, scope, team_id, permissions, revoked_at)`；不存明文；Bearer 格式、权限上限与失效由 service 校验（ADR 0016）。 |
| TOTP / 预认证 | 一次性预认证、管理员重置 | 改版 | 新增 `user_totp`（加密秘密）与 `auth_challenges`（一次性哈希、尝试次数、消费时间）；规则见 ADR 0016，旧格式无迁移。 |
| 团队、成员与角色 | 团队多租户、6 个内置角色模板、RBAC 防提权、最后管理员保护 | 改版 | 团队/成员/角色正规化为 `teams`、`team_members`、`roles`、`role_permissions`、`user_roles`；权限目录与 6 个模板由 #32 形成草案（待评审）、#57 在 `internal/authz` 实现静态校验（ADR 0017），角色表达式逐行存储；旧角色数据迁移放弃。 |
| 权限表达式 | `resource:action` 表达式与 `*` 仅平台管理员 | 保留 | `role_permissions.permission` 与 `api_keys.permissions` JSON；语法、目录与模板由 #32 形成草案（待评审，安全基线/ADR 0017）、#57 在 `internal/authz` 实现校验；环境范围级别与目录动作命名空间隔离。 |
| 环境授权与例外 | 环境授权边、标签批量授权、限时例外、团队通道分别求值 | 保留 | `environment_grants`、`environment_tags`（仅批量操作选择器，不参与运行时）、`environment_grant_exceptions`（含到期与理由）；运行时范围只来自授权边与有效例外，级别 read<use<manage 与目录动作命名空间隔离，数据库不存权限缓存（ADR 0017）。schema 当前无 `authz_epoch` 列；#58 判定引擎不跨请求缓存，每次请求重新构建 `AuthzContext`，仅在请求内 memoize 事实，未来有界缓存只能把 epoch 作为失效提示。 |
| 对象归属与共享 | 对象归属唯一事实源、共享仅引用权、标签不可伪造、对账三类漂移 | 保留 | `object_ownership` 以 `(env_id, object_kind, object_id)` 唯一归属；`object_shares` 仅 `permission=reference`；服务端剥离标签；对账任务由 #66/#92 实现；#58 判定引擎按归属/共享（仅引用）求值对象层并支持批量预检。 |
| 审计日志 | 变更/拒绝/认证事件入库、敏感值打码、查询与导出 | 改版 | `audit_logs` 增加 `chain_id`/`chain_seq`/`prev_hash`/`row_hash`/`severity`/`outcome`/`actor_type`；旧库迁移与旧混合版本 seq 冲突处理不继承（矩阵第 4 节），新实现与业务同事务写入。 |
| 审计防篡改 | 本地哈希链 + HMAC-SHA256 锚点、保留裁剪标记、密钥轮换与已知尾部/HMAC 边界 | 改版 | 新增 `audit_chains`、`audit_anchors(kind=anchor/prune)`、`audit_retention_rules`；每副本独立链，历史 `key_id` 可验签但密钥不落库；旧锚点回填不继承（ADR 0013）。 |
| 审计转发与导出 | Syslog/Webhook 至少一次、死信可重放、导出断点续传与签名清单 | 改版 | 新增 `audit_exports` 与独立 `audit_forwarder_deliveries`（`dedupe_key`、重试、租约、死信）；Syslog TLS 与 VERP 类增强延期，旧投递表迁移放弃。 |
| Outbox 与事件 | 事务性事件、SSE 游标续传、保留清理水位 | 保留（改版实现形态） | `event_outbox` + `event_outbox_state.pruned_through_seq`；PG `NOTIFY` 与 SQLite 进程内广播只是唤醒，持久事实在 outbox；具体代码 #44。 |
| 副本心跳与选主 | 多副本存活视图、单例维护、TTL 接管、term 围栏 | 改版（新增数据库事实源） | `replicas` 与 `leader_leases` 从进程内/无状态改为数据库租约；满足 ADR 0007/0008；旧单机假设不再成立。 |
| Agent 注册与归属 | 节点凭据绑定 `(node_id, environment_id)`、可吊销、归属租约单持有者、故障转移 | 改版 | `nodes`/`node_credentials`/`agent_registrations`/`agent_ownership`；租约以节点为键并带 `lease_id` 围栏；不新增 schema 表/列；控制面消息集合见 [Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md)，批量升级不新增隧道消息。 |
| Agent 批量升级 | 计划、选择器、状态机、暂停/恢复/回滚/重试、节点能力不足标记 | 保留 | `agent_upgrade_batches`、`agent_upgrade_nodes`、`node_tags`；实际替换由节点侧执行器完成，进度事件走 outbox。 |
| 团队配额 | 四维上限、pending 占用、事务串行化、补偿/对账、15 分钟事件去重 | 改版 | 新增 `team_quotas`、`team_quota_usage`、`quota_reservations`（幂等键 + 状态 + 过期）；阈值预警表明确放弃，配额拒绝事件由通知投递去重。 |
| 企业身份与绑定 | OIDC/LDAP/SAML/SCIM、凭据加密、绑定视图、JIT、组只映射团队、删除身份源回收同步成员 | 改版 | `identity_providers`、`identity_provider_bindings`、`identity_groups*`、协议状态/兑换码/重放表、`scim_tokens`；不再按邮箱自动绑定；旧身份表迁移放弃。 |
| 身份增强项 | LDAP 嵌套组/内置同步调度、SCIM `/Bulk`/出站同步、目录删除联动停用 | 放弃（v0.1.0） | 不建对应表；按矩阵 §5.1 延期，保留最小集。 |
| 通知与投递 | 终态失败事件投影、独立 outbox、退避/死信/突发合并/抑制、邮件固定收件人与 TLS | 改版 | `notification_channels`、`notification_deliveries`（唯一 `dedupe_key`、租约、死信只读）、`notification_suppressions`；旧通知状态表迁移放弃；深链/退信解析/死信重放放弃。 |
| 镜像扫描与部署阻断 | 扫描结果、策略默认关闭、失败不产出零漏洞、findings 最新成功 + 30 天、覆盖新鲜度计算 | 保留 | `scan_policies`、`scan_results`、`scan_findings`；数据库不存“0 漏洞”占位，失败行带 `status=failed`；K8s/Helm 扫描不在范围。 |
| 镜像任务与构建 | 拉取/构建入队、断线不中止、进度事件、构建上下文限额 | 改版 | 统一走 `tasks`（类型由实现登记）与 `event_outbox`；构建原始日志与更大上下文延期；旧任务表不迁移。 |
| Stacks 与部署 saga | 唯一 `(env, project_name)`、11 步 saga/补偿日志、端口预占按堆栈对账、失败保留记录 | 改版 | `stacks`、`stack_resources`、`deployment_sagas`、`deployment_saga_steps`、`port_claims`；`stacks.git_*` 列保留只读且 `git_auth` 仅密文；Git 拉取部署延期。 |
| 共享存储与文件 | 文件元数据存相对对象键，产物可跨副本读取 | 改版 | 不落 BLOB/宿主绝对路径；`users.avatar_key`、`audit_exports.artifact_key`、`system_settings` 内路径均相对键；共享性/写探测为运维配置，#122 实现。 |
| 旧浏览器 JWT refresh / JWT 会话 | 旧实现 JWT access/refresh 双 token | 放弃 | ADR 0004 改用服务端透明会话 + CSRF/Origin；无 refresh 端点与 token 表。 |
| 旧数据迁移 | Rust/更早 Go 数据迁移、旧混版审计 seq/锚点回填 | 放弃（v0.1.0） | 全新安装、单初始 schema；矩阵第 4 节明确不适用；迁移机制 M9 另立。 |
| 许可/能力门控与旧 edition | `GET /edition`、`CAPABILITY_REQUIRED`、CE/EE 许可表 | 放弃 | `modules.*` 是唯一运营门控，存 `system_settings.document`，不建许可/能力表。 |
| Windows/设备直通 | `credential_spec`/`isolation`、挂载类型/设备直通 | 放弃 | 不建列；仅保留 `environment_security_policies.allow_devices` 兼容字段，无实际效果。 |
| 集群/Helm 资源快照 | 将 K8s/Helm 资源明细落库 | 放弃 | 数据面直读 K8s/Helm API；数据库只存 `environments.kubeconfig_encrypted`、`helm_repos` 及部署 saga/任务等操作状态，避免双份事实源。 |

## 6. 模块边界与交接

| 承接 issue | 边界 | schema 交接 |
| --- | --- | --- |
| #37 国密接缝与私有装配 | 不新增表/列；`*_encrypted` 信封宽度保持 `TEXT`。 | 已交付 [ADR 0025](./adr/0025-crypto-suite-private-assembly-and-key-rotation.md) 与[密码套件、私有装配与密钥环规格](./specs/crypto-suite-and-keyring.md)（草案，待评审）、`internal/crypto` 契约骨架与 `tools/cryptocheck` 门禁；与 #41 对齐 v1 信封（`v`/`alg`/`key_id`/`nonce`/`ciphertext`/`context`）与 `key_id` 轮换；不得把密钥材料写入任何表。 |
| #38 配置、组合根与角色启动 | 不新增表；实现 SQLite 本地目录/锁、WAL/PRAGMA、HA fail-closed、`ROLE`。 | 读取 DSN/数据目录/存储目录；不改变 DDL。 |
| #39 领域基础类型 | 不新增表；UUIDv7、UTC 毫秒、Secret 类型、错误模型。 | 对应全局约定与 `*_encrypted` 信封；不生成替代主键格式。 |
| #40 Store 双方言与单初始 schema 初始化 | **已落地**：`internal/store` 接入 `modernc.org/sqlite` 与 `pgx/v5` 纯 Go 驱动、双方言 `DB`/`Tx` 抽象、SQLite 单连接/PRAGMA/进程锁与 #38 配置锁交接、PG 连接池/超时；嵌入两份单初始 DDL 执行 `Initialize`/`VerifySchema`、校验 `schema_meta` 单行与规范化结构指纹；`db-reset` 同时清理默认 SQLite 开发库。 | **已实现**：执行 DDL 并写入 `schema_meta` 单行（`schema_name='containix-initial'`），保持 #31 形状；SQLite 临时文件库（禁止 `:memory:`）与 PostgreSQL 独立 schema 实际执行 DDL/初始化测试（`CONTAINIX_TEST_POSTGRES_DSN`）；覆盖重复初始化、未知表/视图、`schema_meta` 缺失/篡改/版本不符、指纹不一致（删索引/加列）、不完整 schema、事务/错误映射，以及下方可由 schema 验证的唯一/外键/CHECK/级联约束；不引入迁移链。**未实现部分**：下方跨表环境一致性与最后 owner 的服务层拒绝逻辑及对应 service 测试仍由下游承接（见下）。 |
| #41 CryptoSuite 与密钥轮换 | **已落地**：不新增表；标准 provider、AES-256-GCM v1 信封、alg/key_id/context、密钥环加载/状态迁移、`SignMAC/VerifyMAC`、双读单写 CAS 重加密引擎与 `internal/store` 双方言适配（`NewRotator`/`StoreRotationBackend`）；`stacks.git_auth` 保持只读不轮换。 | 列映射/信封轮换测试覆盖全部可写 `*_encrypted` 列（含 `oidc_auth_states.code_verifier_encrypted`）与只读 `stacks.git_auth`；#51 已接入 `user_totp.secret_encrypted`（v1 信封上下文绑定、密钥环缺失 fail-closed 503）；业务 service 读写、`audit_anchors.key_id`/`mac` 校验与游标接入仍由 #66/#76/#77/#107/#118/#125/#126/#132/#133/#136/#137 落地；密钥只来自只读 `CONTAINIX_KEYRING_FILE`（主用/次用/退役）。 |
| #44 Outbox、事件总线与 worker | 实现 outbox/ LISTEN/NOTIFY/进程内广播、选主、任务生命周期与排空。 | 使用 `event_outbox`、`event_outbox_state`、`replicas`、`leader_leases`、`tasks`；PG 用 `FOR UPDATE SKIP LOCKED` 认领并以 `(id, lease_owner, lease_id)` 围栏更新；SQLite 用 `BEGIN IMMEDIATE` 与单进程事务。 |
| 下游领域（#54–#146） | 按矩阵实现各 service/页面/worker；不新增跨入口授权缓存或重复事实源。 | 使用对应领域表；任何 schema 变更仍须走 #31 同规则（双方 DDL、形状校验、文档同步）并重建开发数据。 |

**服务层跨表约束与显式测试项**：以下约束不由单列外键完全表达，必须由 service 事务校验，并列为 #40 Store/约束测试与对应下游领域测试的显式用例。**#40 落点与交接**：#40 的双方言测试（`internal/store/constraints_test.go`）已覆盖这些表组的 schema 级唯一、外键、CHECK、级联删除与身份源删除仅回收同步成员（手工成员保留）；跨表环境一致性与“不得移除最后 owner”的拒绝逻辑需要 service 事务校验，**尚未实现**，不得将 #40 的 schema 测试视为已完成服务层约束；下游 #99/#100/#101/#140/#125/#129 必须补充错配拒绝、最后 owner 拒绝与一致数据成功路径的服务层测试：

- **跨表环境一致性**：`node_credentials` 与 `agent_registrations` 的 `(node_id, env_id)` 必须与 `nodes.env_id` 一致；`agent_upgrade_nodes.node_id` 所属节点的 `env_id` 必须等于 `agent_upgrade_batches.env_id`；`deployment_sagas (stack_id, env_id)` 与 `port_claims (env_id, stack_id)` 必须与 `stacks.env_id` 一致；`quota_reservations.env_id` 必须与其 stack/service/container 来源环境一致。服务层在写事务内校验并在不一致时拒绝（不能依赖跨表触发器）。测试必须覆盖跨环境错配被拒绝、级联删除行为与一致数据成功路径（**#40 schema 级约束测试已覆盖级联/唯一/外键；服务层错配拒绝仍待 #99/#100/#101/#140 落地**）。
- **身份源删除与最后 owner**：删除 `identity_providers` 会级联删除 `team_members` 中 `source IN ('identity', 'scim')` 且 `identity_provider_id` 指向该身份源的同步成员关系（手工成员保留）；service 必须在删除前/同事务检查不得使任一团队失去最后 `owner`（拒绝删除或要求先转移 owner），不能仅依赖 CASCADE。测试必须覆盖级联只回收同步成员、手工成员不受影响、删除导致最后 owner 被移除时被拒绝/需转移（**#40 schema 级测试已覆盖级联只回收同步成员与 `team_members` CHECK；最后 owner 拒绝仍待 #125/#129 落地**）。

## 7. 形状断言与 v1.0.0 迁移门禁

### 7.1 形状断言规则

`tools/schemacheck` 解析两份 DDL 并归一化后比对（随 `mise run test` / `mise run verify` 执行）：

- **表与列**：表名集合、每表列名集合、列顺序不参与比较；比对类型族（`INTEGER`/`INT`/`BIGINT`/`SMALLINT` → integer，`TEXT`/`VARCHAR`/`CLOB` → text，`BLOB`/`BYTEA` → blob）、可空性（`NOT NULL` 必须双方显式一致；主键列必须显式 `NOT NULL`）、默认值（有无与归一化表达式）与列级/表级 `CHECK` 表达式。
- **键与约束**：主键列及顺序、唯一约束集合（列级与表级统一）、外键（本地列、引用表/列、`ON DELETE`/`ON UPDATE` 动作，缺省归一化为 `no action`）必须一致；校验工具同时检查外键与唯一约束引用的表/列必须存在，并拒绝 `code_verifier` 等禁止的明文秘密列（必须使用 `*_encrypted` 信封列）。
- **索引**：索引名、所属表、`UNIQUE`、列顺序与部分索引 `WHERE` 归一化后必须一致。
- **自增与宽整数**：SQLite `INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT` 与 PostgreSQL `BIGINT NOT NULL GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY` 归一化为同一自增属性；`event_outbox.seq` 必须为非空自增主键。PostgreSQL 中所有时间/序号/大数值列（`*_at`、`seq`、`*_seq`、`*_bytes`、`term`、`cpu_millis`、`row_count` 等）必须使用 `BIGINT`；SQLite 仅允许 `INTEGER`/`TEXT`。
- **单初始 schema 约束**：DDL 只允许 `CREATE TABLE`/`CREATE INDEX`；`PRAGMA` 仅 SQLite 允许（PostgreSQL DDL 出现 `PRAGMA` 校验失败）；出现 `ALTER`、`DROP`、`INSERT` 等迁移/种数据语句时校验失败。必需表/列契约（下游 #40/#41/#44 依赖的 `replicas`、`leader_leases`、`event_outbox`、`event_outbox_state`、`agent_ownership`、`tasks`、`audit_*`、投递表、配额表、身份表等）由 `tools/schemacheck` 检查。
- **运行期一致性（#40 已落地）**：形状解析仅是纯 Go 静态校验；#40 已在 `internal/store` 补充实际执行测试——SQLite 测试使用**临时文件数据库，禁止 `:memory:`**（WAL/共享内存/锁语义与文件库一致）实际执行两份 DDL/初始化，PostgreSQL 测试使用 CI/nightly 提供的 `CONTAINIX_TEST_POSTGRES_DSN` 在独立 schema 实际执行两份 DDL/初始化；覆盖重复初始化幂等/并发初始化（PG 事务级 advisory lock）、未知对象（SQLite 表/视图/触发器；PG 表/视图/物化视图/分区表/外部表、非 internal 触发器、函数/过程、非预期序列与枚举/域/复合/范围类型）、方言严格类型漂移（PG `BIGINT→INTEGER`/`TEXT→VARCHAR(4)`；SQLite `INTEGER→BIGINT`/`TEXT→VARCHAR(4)`）、`schema_meta` 缺失/篡改/版本不符、指纹不一致、SQLite PRAGMA/单写约束/原始连接 `BEGIN IMMEDIATE` 锁验证/数据库文件 0600、事务与错误映射，以及第 6 节可由 schema 验证的唯一/外键/CHECK/级联（跨表环境一致性与最后 owner 的服务层拒绝仍按第 6 节交接下游 service 测试，不声称已实现）。结构指纹（`internal/schemashape` 共享形状规则，类型族归一）由 `Initialize`/`VerifySchema` 对实际数据库结构与嵌入 DDL 比对，并叠加方言严格列类型校验（SQLite `INTEGER`/`TEXT`；PG `format_type` 后仅 `bigint`/`text`）及 PG 约束/索引元数据校验，不一致返回 `ErrSchemaMismatch` 且不自动修复。测试随 `mise run test` 运行（本地可 `mise run db-up` 后导出 DSN 或运行 `mise run test-store`）；手动本地验证结果记录在 PR 中，细节见 [ADR 0026](./adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)。

### 7.2 v1.0.0 迁移门禁

- v1.0.0 前只保留单初始 schema，无迁移链；修改 schema 的做法是同时修改 `schema/sqlite.sql` 与 `schema/pg.sql`、更新本数据模型与测试、重建开发数据（ADR 0002）。
- `schema_meta` 只标识单初始 schema，不是版本化迁移账本；不得在 v1.0.0 前引入“伪迁移”表或复制旧实现迁移约束。
- 发布工作流 `.github/workflows/release.yml` 对 `v1.*` tag 执行迁移门禁：要求仓库根存在 `deploy/MIGRATIONS_READY` 标记文件，否则阻断发布；v0.x tag 不检查该标记。
- v1.0.0 或任何宣布为公开支持的版本前必须补齐：版本化迁移机制与迁移表（#160）、基线迁移与升级测试（#161）、升级/回退文档（#162），并同步更新发布文档与工作流门禁；缺失时发布必须阻断。
- 本 issue 不实现迁移框架或 `deploy/MIGRATIONS_READY`；在 #160–#162 完成前 `deploy/MIGRATIONS_READY` 不应存在。

## 8. 来源

- SQLite 建表、类型与 `AUTOINCREMENT`：https://www.sqlite.org/lang_createtable.html
- SQLite WAL 与临时文件/锁语义：https://www.sqlite.org/wal.html
- SQLite 部分索引：https://www.sqlite.org/partialindex.html
- SQLite 日期时间函数（`unixepoch`）：https://www.sqlite.org/lang_datefunc.html
- PostgreSQL `CREATE TABLE`（含 identity 列与约束）：https://www.postgresql.org/docs/current/sql-createtable.html
- PostgreSQL 部分索引：https://www.postgresql.org/docs/current/indexes-partial.html
- PostgreSQL 日期时间函数（`clock_timestamp`/`extract`）：https://www.postgresql.org/docs/current/functions-datetime.html
- PostgreSQL `FOR UPDATE SKIP LOCKED`：https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- 决策与 ADR：[非功能能力决策表](./specs/non-functional-decisions.md)、[ADR 0002](./adr/0002-schema-and-migration.md)、[ADR 0006–0015](./adr/README.md)、[功能-页面-API 对齐矩阵](./specs/feature-page-api-matrix.md)
