# ADR 0008：SQLite 单进程与 fail-closed 边界

[English](../../en/adr/0008-sqlite-fail-closed.md)

> 状态：草案（待评审）

## 背景

SQLite 适合单机轻量部署，但 WAL 依赖同机共享内存且只允许单写者，无法安全支撑多进程/多副本。旧实现与矩阵要求 SQLite 模式在需要跨进程原语时 fail-closed，需要明确哪些配置被拒绝以及单进程下的替代语义。

## 决策

- SQLite 模式仅允许 `CONTAINIX_DB_DRIVER=sqlite` + `CONTAINIX_ROLE=all` + 不存在任何 HA/多进程信号（`HA_ENABLED=false`、`INTERNAL_URL`/`INTERNAL_TOKEN` 为空、角色未拆分）+ `CONTAINIX_DATABASE_URL` 为空。违反任一项启动即非零退出、不监听端口。
- 启动时以 `<DATA_DIR>/containix.lock` 的独占非阻塞文件锁（`LOCK_EX|LOCK_NB`）确保同一数据目录只有一个服务进程；获取失败 fail-closed。
- 数据库连接必须启用并确认 `journal_mode=WAL`、`busy_timeout=5000`、`foreign_keys=ON`、`synchronous=FULL`；写事务保持短小，读改写使用 `BEGIN IMMEDIATE` 避免锁升级冲突。`DATA_DIR` 必须在本地文件系统；WAL 不支持网络文件系统。
- 单进程语义：outbox 仍持久化行以支持 SSE 重放与重启恢复，但提交后使用进程内广播唤醒；任务用单进程事务认领；leader 维护由本进程承担；`/internal/*` 返回 404。
- 启动时回收/接管上一实例遗留的单进程租约（Agent 归属、任务 `running` 行等按 ADR 0011/0015 规则处理），不得把遗留租约视为其他活跃副本。
- 任何需要跨进程原语的运行期路径必须被配置禁用或返回明确错误，禁止静默降级为“尽力多副本”。

## 备选方案

- 允许多个进程共享同一 SQLite 文件（如 `ROLE=api` + `ROLE=worker`）：WAL 虽有并发读，但仍是单写者且依赖同机共享内存，锁竞争与一致性风险高，无法扩展为跨主机 HA；fail-closed 更清晰，否决。
- SQLite 配置了 HA 时自动回退为单进程：会掩盖部署错误并导致副本间状态不一致，否决。
- 默认使用 PostgreSQL：增加本地开发与单机部署成本，保留 SQLite 默认更符合轻量定位，否决。

## 后果

- SQLite 形态没有 HA，主机故障需停服并从备份恢复；不支持水平扩展。
- 同目录误启动第二个进程会在启动阶段失败并给出明确日志，而不是产生数据损坏风险。
- 测试覆盖配置组合矩阵、锁文件冲突、WAL/pragma 断言与启动恢复（`internal/config`、`internal/store`）。

## 来源

- https://www.sqlite.org/wal.html
- https://www.sqlite.org/lang_transaction.html
- https://www.sqlite.org/pragma.html
