# ADR 0026：Store 双方言驱动与单初始 schema 结构指纹

[English](../../en/adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)

> 状态：草案（待评审）

## 背景

v1.0.0 前只保留一份单初始 DDL（[ADR 0002](./0002-schema-and-migration.md)），默认 SQLite 单进程 fail-closed（[ADR 0008](./0008-sqlite-fail-closed.md)），多副本使用 PostgreSQL。此前仓库只有 `schema/sqlite.sql`、`schema/pg.sql` 与静态形状校验，没有运行期驱动、DDL 执行、结构校验或测试。需要为下游服务与后台组件提供统一的纯 Go 数据库抽象，并满足 #40 的显式阻塞项：SQLite 必须用临时文件库（禁止 `:memory:`）、PostgreSQL 必须通过 `CONTAINIX_TEST_POSTGRES_DSN` 实际执行初始化，且结构指纹、`schema_meta` 校验与错误映射双方言一致。

## 决策

- **驱动与锁定版本**：
  - SQLite 使用 `modernc.org/sqlite v1.64.0`（内嵌 SQLite 3.54.1，纯 Go 转译，BSD-3-Clause）。其 `go.mod` 要求 `modernc.org/libc v1.80.1`，`go.mod` 按官方文档钉在同一版本；不引入 CGo。官方来源：https://pkg.go.dev/modernc.org/sqlite@v1.64.0 、https://gitlab.com/cznic/sqlite 、https://www.sqlite.org/docs.html （2026-12-25 核对）。
  - PostgreSQL 使用 `github.com/jackc/pgx/v5 v5.14.0`（MIT，纯 Go，`pgxpool`）。官方来源：https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0 、https://github.com/jackc/pgx/releases/tag/v5.14.0 （2026-12-25 核对）。
  - 两者在 `go.mod` 中直接 `require`，由 Renovate `gomod` 跟踪；升级驱动须同步更新本 ADR、官方来源与双方言测试。
- **Store 抽象（`internal/store`）**：
  - 暴露 `Dialect`（`sqlite`/`postgres`）、`DB`（`Exec`/`Query`/`QueryRow`/`Begin`/`Ping`/`Close`）、`Tx`、`Rows`、`Row`、`Result` 与 `TxOptions`；SQL 参数占位符统一写 `?`，PostgreSQL 重绑定为 `$1..$n`（跳过单/双引号字符串与标识符、`E'...'` 转义字符串、行注释、嵌套块注释、美元引用字符串与 `?|`/`?&` 操作符）。数据模型 JSON 以 `TEXT` 存储，不使用 PostgreSQL JSONB 专有操作符；孤立 JSONB `?` 操作符与占位符不可区分，明确不支持在共享 Store API 中使用（需专用内部 SQL）。
  - 不实现业务表 CRUD、outbox、worker、选主、迁移框架或 HTTP 接线；业务语义与错误到 `internal/core` 错误码的映射由服务层负责（#44/#49+）。
- **SQLite 打开约束**：
  - 仅接受普通文件路径（拒绝符号链接）；拒绝 `:memory:`、含 `:memory:`/`mode=memory` 的 DSN 与 `file:` URI，避免 WAL/共享内存/锁语义漂移。打开前创建数据库文件并收紧为 `0600`（锁文件同样 `0600`），WAL/SHM 随数据库文件权限；目录权限（`DATA_DIR` 默认 0750，生产可更严格）仍是保护数据目录与 sidecar 文件的第一层边界并须在部署文档/运维中维持。
  - 每连接通过 DSN 设置 `busy_timeout=5000`、`journal_mode=WAL`、`foreign_keys=ON`、`synchronous=FULL` 与 `_txlock=immediate`；打开后立即校验 `PRAGMA` 实际值，不满足则关闭并返回 `ErrSQLiteConfiguration`（fail-closed）。
  - 连接池固定 `MaxOpenConns=1`/`MaxIdleConns=1`（单连接串行语义）：写事务使用 `BEGIN IMMEDIATE`、只读事务使用延迟 `BEGIN`，避免 SQLite 锁升级与并发写冲突；WAL 仍启用，未来若拆分读写池须另立 ADR 并补充测试。
  - 进程级独占锁仍为 `<DATA_DIR>/containix.lock`（与 #38 `Config.Prepare` 同一路径与 `flock` 语义）；`OpenSQLite` 默认自行获取 `LOCK_EX|LOCK_NB`。`#38` 已获取锁时，通过 `Config.SQLiteLockFile()` + `store.WithHeldLockFile` 交接，Store 校验文件身份但不释放调用方句柄；同时用进程内注册表阻止同一路径重复打开。
- **PostgreSQL 打开约束**：
  - 只接受合法 `postgres://`/`postgresql://` URL；用 `pgxpool.ParseConfig` 解析 DSN，不回显 DSN 或口令；默认 `MaxConns=10`、`MinConns=0`、连接超时 5s、Ping 超时 5s、连接寿命 1h、空闲 30m、健康检查 1m、`application_name=containix`；支持选项覆盖连接池上限与超时。
  - 打开阶段执行带超时的 `Ping`；失败关闭连接池并归一化错误。`Begin` 的 `ReadOnly` 映射为 `pgx.TxOptions.AccessMode=pgx.ReadOnly`。
  - `Initialize` 在事务内通过 `pg_advisory_xact_lock`（按 database+schema 派生键）串行化同一 database/schema 的并发初始化，避免并发 DDL 竞态并保持已初始化/篡改 fail-closed 语义。
- **单初始 schema 初始化与结构指纹**：
  - `schema` 包用 `//go:embed` 内嵌 `sqlite.sql` 与 `pg.sql`，运行期不依赖工作目录；测试校验嵌入内容与仓库文件一致。
  - 形状解析、校验与指纹统一位于 `internal/schemashape`（`tools/schemacheck` 仅是薄 CLI 包装），共享规则与 ADR/#31 形状断言一致。
  - `Store.Initialize` 在事务中执行嵌入 DDL（SQLite 跳过 `PRAGMA` 语句，因为连接配置已在打开时完成并校验），随后写入单行 `schema_meta`：`id=1`、`schema_name='containix-initial'`、`applied_at` 为 UTC 毫秒。保持 #31 定的三列表形状，不新增版本/指纹列，也不引入迁移表。
  - 空库初始化重复调用幂等（不更新 `applied_at`）。已初始化时 `Initialize`/`VerifySchema` 校验：当前 schema 对象集合必须全部为预期表且无未知对象；`schema_meta` 必须恰好单行且名称/时间合法；对实际数据库结构计算规范化指纹并与嵌入 DDL 比较，并额外执行方言严格列类型检查（SQLite 原始类型仅允许 `INTEGER`/`TEXT`，PostgreSQL `format_type` 归一后仅允许 `bigint`/`text`），因此 `BIGINT→INTEGER` 或 `TEXT→VARCHAR(4)` 等类型族不变的漂移同样返回 `ErrSchemaMismatch`。任何未知对象、类型/元数据漂移、缺失/篡改、部分 schema 或指纹不一致均 fail-closed，不自动修复。
  - 未知对象检查范围：SQLite 检测主库用户表/视图/触发器（排除 `sqlite_%` 内部对象）；PostgreSQL 检测 `current_schema()` 下非预期表/视图/物化视图/分区表/外部表、非 internal 触发器、函数/过程/聚合/窗口函数、非预期序列（按预期 DDL 的 identity/自增列依赖计算允许集合，仅允许绑定预期自增列的序列）、以及除表行类型外的枚举/域/复合/范围类型。意外索引、列或约束差异由结构指纹返回 `ErrSchemaMismatch`。
  - PostgreSQL 内省同时严格校验约束非 deferrable/deferred、已 validated、CHECK 非 NO INHERIT、FK 默认 match simple，以及索引使用 btree、无 INCLUDE 列、valid、非 NULLS NOT DISTINCT；不满足返回 `ErrSchemaMismatch`。
  - 结构指纹：表/列顺序无关（列按名字排序）、类型族归一（SQLite/PG 类型差异归一）、默认可空/自增/主键顺序/唯一集合/外键集合/CHECK 集合/索引形状纳入；CHECK 合并列级与表级，并对 SQL 表达式做确定性规范化（`IN` 与 `= ANY (ARRAY[...])`、`BETWEEN` 与范围合取、多余括号、PG 隐式 `::text`/`::bigint` 转换、`!=`/`<>` 等价）。PostgreSQL 实际结构由 `pg_class`/`pg_attribute`/`pg_constraint`/`pg_index` 目录查询并配合 `pg_get_expr` 规范化后得出；SQLite 从 `sqlite_master` 重新解析 DDL。双方言嵌入 DDL 产生同一 `sha256:<hex>` 指纹（`containix-schema-shape-v1` 域前缀）。
  - 结构校验范围为 PostgreSQL `current_schema()` 与 SQLite 主库对象；测试通过唯一 schema 隔离，避免共享数据库全局状态。
- **错误归一化**：
  - 统一返回 `*store.Error{Kind, Code, Table, Column, Constraint, Cause}`，类别包括唯一、外键、CHECK、NOT NULL、其他约束、冲突（可重试）、不可用与其它；暴露 `ErrUniqueViolation` 等可用 `errors.Is` 判断的哨兵；`Error()` 不包含 SQL、参数值或驱动原始消息，`Unwrap` 保留原因供内部诊断。
  - PostgreSQL 映射 SQLSTATE `23505`/`23503`/`23514`/`23502`，冲突类 `40001`/`40P01`/`55P03`，连接类 `08xxx`/`57P01`–`57P03`；SQLite 映射扩展码 UNIQUE/PRIMARYKEY/ROWID、FOREIGNKEY、CHECK、NOTNULL、BUSY/LOCKED。
- **测试**：
  - SQLite 测试一律使用 `t.TempDir()` 下的临时文件数据库，禁止 `:memory:`；覆盖 WAL/PRAGMA/单连接/单写事务串行、进程锁与 #38 配置锁交接、并发写入。使用独立原始 SQLite 连接在 Store 写事务尚未执行任何 SQL 时验证 `BEGIN IMMEDIATE` 已持有写锁（raw `BEGIN IMMEDIATE`/写操作返回 `SQLITE_BUSY`），并断言 DSN `_txlock=immediate`；验证已有 0644 数据库在打开后收紧为 0600 且锁/WAL/SHM 为 0600。
  - PostgreSQL 测试读取 `CONTAINIX_TEST_POSTGRES_DSN`（缺失时跳过）；每个测试创建唯一 schema 并通过 DSN `search_path` 隔离，结束时 `DROP SCHEMA ... CASCADE`，不依赖共享表状态。CI `go` job 与 nightly 提供 `postgres:18-alpine` service；本地用 `mise run db-up` 并导出对应 DSN。另覆盖类型漂移（`BIGINT→INTEGER`、`TEXT→VARCHAR(4)`）、函数+触发器/独立函数/额外序列/枚举/复合类型/视图拒绝，以及多 Store 并发 `Initialize` 成功且仅单行 `schema_meta`。
  - 覆盖重复初始化、未知对象（表/视图/触发器/函数/序列/类型）、类型漂移、`schema_meta` 缺失/篡改/版本不符、指纹不一致（删索引/加列）、不完整 schema、并发初始化、事务提交/回滚、`ErrNoRows`/`ErrTxDone`/`ErrClosed`、错误映射，以及数据模型第 6 节中可由 schema 验证的唯一/外键/CHECK/级联约束。
  - 数据模型第 6 节的服务层跨表环境一致性与“不得移除最后 owner”校验**不在** Store 实现：Store 测试只验证 schema 级外键/唯一/CHECK/级联（含身份源删除只回收同步成员），并在测试与文档中明确交接给 #99/#100/#101/#140/#125/#129 的服务事务校验测试，不声称已实现。
- **mise 任务**：新增 `test-store`；`db-reset` 在重建开发 PostgreSQL 外清理默认 `.tmp/data` 下的 SQLite 开发数据库文件（须先停服）；`fmt`/`fmt-check` 纳入 `schema` Go 包。

## 备选方案

- **`github.com/mattn/go-sqlite3`**：成熟但需 CGo，违反 `CGO_ENABLED=0`、静态二进制与公开构建约束，否决。
- **`github.com/ncruces/go-sqlite3 v0.39.0`**：经评估亦为纯 Go（wazero WASM），但引入 WASM 运行时层且仍处 v0.x；`modernc.org/sqlite` 与本仓 `database/sql`/DSN `_pragma` 用法直接匹配，当前选择 modernc，未来如需切换须重新评估并更新 ADR。
- **仅用 `pgx/v5/stdlib` 的 `database/sql` 封装**：可行但放弃 `pgxpool` 原生连接池与 PostgreSQL 错误细节；直接使用 `pgxpool` 并在 Store 内包装接口更清晰，否决。
- **SQLite `:memory:` 测试**：无法覆盖 WAL、`-shm` 共享内存与文件锁语义，且是 #40 显式禁止项，否决。
- **PostgreSQL 指纹通过在临时 schema 重放 DDL 得出**：要求额外 `CREATE` schema 权限且在启动期执行 DDL 有副作用风险，否决；改用目录内省加共享表达式规范化。
- **把指纹/版本写入 `schema_meta` 新列或迁移表**：违反 #31 定稿形状与“v1.0.0 前无迁移链/版本表”门禁，否决；指纹由嵌入 DDL 与实时结构确定性重算。
- **SQLite 读写分离连接池**：当前选择单连接串行语义以满足 #40 fail-closed 基础；读扩展留待后续性能需求另立 ADR，否决在无基准与锁测试前引入双池。

## 后果

- 双方言构建保持 `CGO_ENABLED=0`，无需本地 C 工具链；但新增 `modernc.org/sqlite`/`modernc.org/libc` 依赖体积，且须按驱动要求固定 `modernc.org/libc` 版本。
- SQLite 单连接会串行化并发请求，吞吐受限但避免锁升级/双写风险；WAL 已启用，未来扩展需补充并发与锁测试。
- PostgreSQL 结构指纹依赖表达式规范化器覆盖当前 schema 的表达式形状；新增 schema 表达式类型或驱动升级时，双方言指纹测试会先失败，须同步扩展规范化与 ADR/测试。
- `schema_meta` 保持三列且不是迁移账本；v1.0.0 前 schema 变更仍需同时编辑两份 DDL、更新数据模型并重建开发数据；版本化迁移与升级测试仍由 #160–#162 承接。
- PostgreSQL 内省已覆盖列类型（严格要求 bigint/text）、约束 deferrable/validated/NO INHERIT/match simple、索引 btree/无 INCLUDE/valid/NULLS NOT DISTINCT；索引列 `NULLS FIRST/LAST`、collation/opclass、约束索引物理细节等更细粒度目录属性尚未纳入指纹，如未来 schema 需要须扩展内省与测试。
- SQLite 独立 JSONB `?` 操作符与位置占位符语法冲突不受支持（数据模型 JSON 为 `TEXT`）；`DATA_DIR` 目录权限仍是 0600 文件权限之外的第一层边界（尤其已有/恢复目录），部署须保持 0750 或更严格。
- Store 不实现业务 CRUD/outbox/worker/#41 加密；下游必须通过 `DB`/`Tx` 抽象使用数据库，并在各自 service 层完成跨表环境一致性与最后 owner 等事务校验。

## 来源

- modernc.org/sqlite v1.64.0 文档与模块：https://pkg.go.dev/modernc.org/sqlite@v1.64.0 · https://gitlab.com/cznic/sqlite · 许可证 BSD-3-Clause（https://gitlab.com/cznic/sqlite/-/raw/v1.64.0/LICENSE）
- pgx v5.14.0 文档与仓库：https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0 · https://github.com/jackc/pgx/releases/tag/v5.14.0 · 许可证 MIT（https://github.com/jackc/pgx/blob/v5.14.0/LICENSE）
- SQLite 文件格式/PRAGMA/URI/锁：https://www.sqlite.org/wal.html · https://www.sqlite.org/pragma.html · https://www.sqlite.org/uri.html · https://www.sqlite.org/lang_transaction.html
- PostgreSQL 目录与函数：https://www.postgresql.org/docs/18/catalog-pg-class.html · https://www.postgresql.org/docs/18/catalog-pg-attribute.html · https://www.postgresql.org/docs/18/catalog-pg-constraint.html · https://www.postgresql.org/docs/18/catalog-pg-index.html · https://www.postgresql.org/docs/18/catalog-pg-proc.html · https://www.postgresql.org/docs/18/catalog-pg-trigger.html · https://www.postgresql.org/docs/18/catalog-pg-type.html · https://www.postgresql.org/docs/18/functions-info.html · https://www.postgresql.org/docs/18/errcodes-appendix.html · https://www.postgresql.org/docs/18/explicit-locking.html#ADVISORY-LOCKS · https://www.postgresql.org/docs/18/sql-syntax-lexical.html
- PostgreSQL 18 基线：https://www.postgresql.org/docs/18/ （2026-12-25 核对）
- pgxpool 配置与事务 API：https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0/pgxpool · https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0#TxOptions
- 相关决策：[ADR 0002](./0002-schema-and-migration.md)、[ADR 0008](./0008-sqlite-fail-closed.md)、[ADR 0015](./0015-task-queue-worker-lifecycle.md)、[数据模型](../data-model.md)
