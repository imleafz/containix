// Package store 提供 SQLite 与 PostgreSQL 双方言数据库抽象、单初始 schema
// 初始化与结构指纹校验。
//
// 边界与约定：
//   - 仅提供通用数据库接口（DB/Tx/Rows/Result/Row）、错误归一化、连接生命周期、
//     SQLite PRAGMA/连接池约束与序列化进程锁；不实现业务表 CRUD、outbox、worker、
//     选主或 HTTP 接线（分别由 #44/#49+ 与 #42/#43 承接）。
//   - SQL 参数占位符统一写 '?'，PostgreSQL 实现自动重绑定为 $1..$n。
//   - SQLite 仅接受文件路径（拒绝 :memory: 与内存 URI），启用 WAL、
//     busy_timeout=5000、foreign_keys=ON、synchronous=FULL 与写事务 BEGIN IMMEDIATE，
//     连接池固定 MaxOpenConns=1 以保持单进程单连接串行语义 fail-closed；
//     数据目录进程锁为 <DATA_DIR>/containix.lock，可与 #38 配置锁通过 WithHeldLockFile 交接。
//   - 初始化（Initialize）在事务中执行嵌入的 schema/sqlite.sql 或 schema/pg.sql，
//     写入单行 schema_meta（schema_name='containix-initial'）；重复调用幂等，已初始化时
//     校验 schema 名称与结构指纹，任何未知对象/缺失/篡改/指纹不一致均 fail-closed。
//   - 错误归一化为 *Error（Kind/元数据）并暴露 errors.Is 哨兵（ErrUniqueViolation 等）；
//     Error() 不含 SQL、参数值或驱动原文，Cause 仅保留给内部诊断。
package store
