// Package store 提供 SQLite 与 PostgreSQL 双方言数据库抽象、单初始 schema
// 初始化与结构指纹校验。
//
// 边界与约定：
//   - 提供通用数据库接口（DB/Tx/Rows/Result/Row）、错误归一化、连接生命周期、
//     SQLite PRAGMA/连接池约束与序列化进程锁，以及 #44 使用的数据库时间表达式
//     （CurrentMillisExpr/CurrentMillis）与 PostgreSQL LISTEN/NOTIFY 专用连接原语
//     （ListenPostgres/NotifyPostgres）；不实现业务表 CRUD、outbox、worker、选主或
//     HTTP 接线（分别由 #44 的 internal/events、internal/ha、internal/worker 与
//     #49+ 业务 service、#42/#43 承接）。
//   - SQL 参数占位符统一写 '?'，PostgreSQL 实现自动重绑定为 $1..$n（跳过引号字符串/
//     标识符、E'...' 转义字符串、行注释、嵌套块注释、美元引用字符串与 ?|/?& 操作符）。
//     数据模型把 JSON 存为 TEXT，不支持 PostgreSQL JSONB 专有操作符；独立 JSONB '?'
//     操作符与占位符不可区分，不得在共享 Store API 中使用（需用内部专用 SQL）。
//   - SQLite 仅接受普通文件路径（拒绝 :memory: 与内存 URI/符号链接），启用 WAL、
//     busy_timeout=5000、foreign_keys=ON、synchronous=FULL 与写事务 BEGIN IMMEDIATE
//     （_txlock=immediate），连接池固定 MaxOpenConns=1 以保持单进程单连接串行语义
//     fail-closed；打开前创建并将数据库文件收紧为 0600，目录权限（DATA_DIR 通常
//     0750 或更严格）仍是保护 WAL/SHM/锁文件的第一层边界；数据目录进程锁为
//     <DATA_DIR>/containix.lock，可与 #38 配置锁通过 WithHeldLockFile 交接。
//   - 初始化（Initialize）在事务中执行嵌入的 schema/sqlite.sql 或 schema/pg.sql，
//     写入单行 schema_meta（schema_name='containix-initial'）；PostgreSQL 初始化通过
//     事务级 advisory lock 串行化同一 database+schema 的并发初始化。重复调用幂等，
//     已初始化时校验 schema 名称/元数据、方言严格列类型（SQLite 仅 INTEGER/TEXT，
//     PostgreSQL 仅 bigint/text）与规范化结构指纹；未知对象（SQLite：表/视图/触发器；
//     PostgreSQL：表/视图/物化视图/分区表/外部表、非 internal 触发器、函数/过程、
//     未被预期 identity 列拥有的序列、非表行类型等枚举/域/复合/范围类型）、缺失/
//     篡改、部分 schema 或指纹不一致均 fail-closed 且不自动修复。
//   - 错误归一化为 *Error（Kind/元数据）并暴露 errors.Is 哨兵（ErrUniqueViolation 等）；
//     Error() 不含 SQL、参数值或驱动原文，Cause 仅保留给内部诊断。
package store
