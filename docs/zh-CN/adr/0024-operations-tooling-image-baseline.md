# ADR 0024：持久化备份、外挂工具与镜像基线

[English](../../en/adr/0024-operations-tooling-image-baseline.md)

> 状态：**草案（待评审）**

## 背景

[ADR 0014](./0014-shared-storage.md) 固定了共享存储与 `/ready` 写探测，[ADR 0015](./0015-task-queue-worker-lifecycle.md) 固定了任务队列；[功能-页面-API 对齐矩阵](../specs/feature-page-api-matrix.md) 要求 Helm 写路径调用外挂 Helm CLI、镜像扫描使用 `trivy-cli`（默认 `SCAN_BACKEND=none`）、不覆盖 K8s/Helm 扫描且失败不产出零漏洞，[ADR 0022](./0022-agent-runtime-policy-and-version-compatibility.md) 固定了 Agent 运行时与能力门控。但 Helm/Trivy 的锁定版本、调用参数/超时/退出码/输出解析/离线策略与模块门控、SQLite/PostgreSQL 备份恢复与密钥环备份边界、镜像多阶段/非 root/只读根/静态二进制/SBOM/签名约束尚未汇总，下游 #103/#117/#118/#122/#153/#154/#155/#156/#157 缺少统一验收基线。

## 决策

规范细节、命令行/参数、退出码映射、备份步骤、RPO/RTO 参考与验收断言见[部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md)（草案，待评审）§6–§9。本 ADR 固定以下决策：

- **外挂工具版本与边界**：服务端镜像锁定内置 Helm CLI `4.3.3` 与 Trivy CLI `0.77.0`（官方发布、Apache-2.0，构建时校验 SHA-256 并保留许可证声明），两者官方 Linux 发布二进制经 2026-12-25 核对为静态链接；`kubectl` 不内置、不作为运行时依赖（K8s API 由 Go 客户端/Agent `tcp` 中继直连，kubeconfig 仅内联 `*-data`、拒绝 `exec`/`auth-provider`/`tokenFile`/路径证书）；`sqlite3` CLI 仅运维维护容器用于在线备份，运行镜像不内置。工具版本常量固定于 `internal/opsbaseline`，升级须同步常量/规格/ADR/镜像/测试与官方发布校验和。
- **惰性可用性与模块门控**：模块关闭（`modules.helm`/`modules.image_scan`/`modules.node_files*`）时路由认证前 404，**不探测、不调用**工具，不阻断未使用工具的启动。首次使用时惰性检查可执行文件与锁定版本并缓存失败/结果；不匹配/缺失/超时按不可用处理（Helm 写/预览 `503 SERVICE_UNAVAILABLE`，扫描 `SCAN_UNAVAILABLE` 且失败行不产出零漏洞），绝不静默降级或绕过 Agent 能力门控（缺 `tcp` 返回 `503 HELM_AGENT_MODE_UNSUPPORTED` + `agent_capability_missing`）。单元测试使用假二进制，不依赖真实 Helm/Trivy 安装。
- **Helm CLI 调用契约**：读路径直读 release Secret 不调用 CLI（`data.release` 为 base64(gzip(JSON))：base64 解码、gzip 解压并 JSON 解析校验，**不是加密/解密**）；写/预览仅允许固定子命令（`helm version --short`、`helm template`、`helm upgrade --install`、`helm rollback`、`helm uninstall`，仓库命令若选 CLI 复用同一执行器），全部通过 `exec.CommandContext` 参数数组（禁止 shell）、净化环境、每次独立临时 HOME/HELM 缓存与 0600 临时 kubeconfig/values 文件；显式 `--wait --timeout <CONTAINIX_HELM_TIMEOUT>`（默认 5m，进程宽限 +30s，超时先 SIGTERM 进程组后 SIGKILL），stdout/stderr 有界。Helm 4.3.3 无非零细分稳定退出码表（主程序通用错误退出 1、`CommandError` 使用其 `ExitCode`），包装层不得凭退出码/stderr 猜测结果或自动重试；写后通过 K8s API 重读 release secret 复核状态，不确定则 `verified=false`/`unknown`。
- **Trivy CLI 调用契约与离线策略**：`CONTAINIX_SCAN_BACKEND` 默认 `none`；`trivy-cli` 时 `trivy version -f json --cache-dir ... --config=""`（私有 0700 工作目录、净化环境；只读取本地缓存元数据，不触发 DB 更新/版本更新检查/网络请求）精确版本 `0.77.0` 并解析 `VulnerabilityDB` 元数据；`Now > NextUpdate` 为 `db_stale`（不算新鲜），缺失/非法为 `db_missing`。扫描输入为领域服务导出的本地镜像归档（`--input`），不向扫描器传注册表凭据或 Docker socket；命令显式 `--format json --output ... --scanners vuln --exit-code 0 --quiet --no-progress --config="" --ignorefile="" --disable-telemetry --skip-version-check`，离线模式追加 `--offline-scan --skip-db-update --skip-check-update --skip-java-db-update`。退出码仅表示运行成功（`--exit-code 0` 使发现漏洞仍退 0）；任何非零/超时/信号均标记 `status=failed`，**绝不产出“0 漏洞”**；严格解析 Trivy JSON（`SchemaVersion==2`、字段/大小上限）映射到 `scan_results`/`scan_findings`（严重级别小写、`FixedVersion` 非空即 fixable=1）。Trivy 本地缓存（BoltDB 单进程锁）位于每副本本地 `CONTAINIX_TRIVY_CACHE_DIR`（默认 `<DATA_DIR>/trivy-cache`），**不得**放共享 `STORAGE_DIR` 或跨副本并发共用；离线 DB 由联网环境预置后按副本拷贝/预填，缺失即失败，过期允许扫描但标记 `db_stale`、由扫描策略/覆盖率决定阻断。
- **备份恢复与持久化**：`DATA_DIR` 仅本地文件系统（WAL 不支持网络 FS）；SQLite 在线备份使用 SQLite Online Backup API（`sqlite3 .backup`/`VACUUM INTO` 维护工具）生成自包含快照并 `PRAGMA integrity_check=ok`，或停服复制整个 `DATA_DIR`（含 `-wal`/`-shm`）；恢复必须停服、删除旧 WAL/SHM 后放置快照/目录并校验。PostgreSQL 由运维使用原生逻辑（`pg_dump -Fc` + `pg_dumpall --globals-only` + `pg_restore`）或物理+PITR（`pg_basebackup` + WAL 归档/托管 PITR，验证基线 PostgreSQL 18）；客户端主版本不得低于服务器（`pg_dump` 不能转储更高主版本服务器）；备份/恢复不得把 DSN/口令放命令行参数，使用 0600 libpq service file（`PGSERVICEFILE`/`PGSERVICE`）与 `.pgpass`（`PGPASSFILE`）或受控文件/净化环境，命令行只出现非秘密 service 名；应用不自动执行备份，HA 副本不等于备份。`STORAGE_DIR` 必须与数据库快照成对一致备份：仅“先数据库后存储”只覆盖创建竞态，**不防止删除/覆盖/孤儿 GC 造成恢复后引用缺失**；必须采用静默窗口（暂停写入/覆盖/删除/GC）完成成对快照、不可变/版本化存储且删除/GC 保留窗口大于备份时间差 Δ 与恢复目标窗口，或卷级一致性快照/双写暂停之一；恢复时成对恢复并先恢复存储在启动应用，恢复演练必须断言无缺失引用。密钥环 `CONTAINIX_KEYRING_FILE` 必须单独加密离线备份并保留所有历史 `key_id`，不与数据库/存储备份混放；丢失将导致加密列永久不可解密、锚点不可验证。参考 RPO/RTO（运维目标非应用保证）：SQLite ≤1h/≤30m（异地 ≤24h）；PG 逻辑 ≤24h/≤1h；PG 物理+PITR 秒–分钟/≤30m；必须定期恢复演练并监控备份与 DB 新鲜度。
- **镜像与供应链**：多阶段构建；`CGO_ENABLED=0` 纯 Go 静态 `containix`/`containix-agent`（公开构建无国密/私有实现；`mise run crypto-check` 与 `mise run build`/Dockerfile 的 `tools/cryptocheck` 二进制检查见 [ADR 0025](./0025-crypto-suite-private-assembly-and-key-rotation.md) 与[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md)，草案待评审）；运行阶段优先 distroless static 或等价非 root 静态基础镜像，UID/GID `65532:65532`，**不含 Node/npm/pnpm/Next.js/nginx/shell/包管理器**；只读根文件系统，可写白名单仅 `CONTAINIX_DATA_DIR`（本地卷）、`CONTAINIX_STORAGE_DIR`（HA 共享卷）、`/tmp`（tmpfs/emptyDir，容量覆盖镜像归档/工具临时文件）与 Agent 凭据目录（0700/0600 原子写）；密钥环/TLS 证书私钥只读挂载；禁止默认挂载 Docker socket/特权/提权能力。K8s 探针用 kubelet `httpGet` `/health`（startup/liveness）与 `/ready`（readiness）及 §4 建议参数，不依赖镜像内 shell/curl。发布使用不可变 `vX.Y.Z` 标签 + digest、多架构 `linux/amd64`/`linux/arm64`、OCI 元数据标签；每次发布生成 SBOM（目标 CycloneDX JSON，工具/版本由 #156 锁定）、校验和、签名与来源证明并可离线验证；发布前按 #157 保留第三方许可证声明（Helm/Trivy Apache-2.0、JS/CSS 许可）并完成脱敏检查。现有 `Dockerfile`/发布工作流尚未包含 Helm/Trivy、非 root 只读根契约、SBOM/签名/多架构校验，由 #153/#154/#156/#157 落地。

## 备选方案

- 请求时直接调用 `helm`/`trivy` 或 shell 拼接：命令行注入、配置污染与不可控输出风险高；采用锁定版本、固定 argv、净化环境与惰性版本检查，否决裸调用/字符串拼接。
- Trivy 在线自动更新/失败视为无漏洞/共享缓存：网络受限时不可用、缓存 BoltDB 锁冲突且会把失败伪装成安全；采用离线标志/每副本本地缓存/失败即 `failed` 且绝不零漏洞，否决自动降级/共享缓存。
- 由应用内置备份端点或定时 `pg_dump`：耦合凭据/权限与运维计划，且备份存储一致性无法在应用内保证；采用原生工具/运维流程与成对备份（备份命令不得把 DSN/口令放入命令行参数，使用 0600 service file/`.pgpass` 或净化环境），否决内置备份服务。
- Helm 写操作自动重试或仅凭退出码判断结果：非幂等副作用会重复，退出码无稳定语义；采用单次执行 + 写后重读 release secret 复核 + `unknown`，否决自动重试。
- 运行镜像保留 shell/curl/Node 或固定 `app.js` 外置静态：扩大攻击面/不满足无 Node/nginx 与 immutable 资源约束；采用 distroless 静态多阶段 + 内嵌资源，否决“便于调试”的宽松镜像。
- 默认 `latest`/仅 tag 无摘要/不签 SBOM：发布不可复现且供应链不可验证；采用不可变标签 + digest + SBOM + 签名/来源证明，否决浮动标签。

## 后果

- #103/#104（Trivy 适配/扫描）、#117/#118（Helm 后端/写路径）、#122（写探测）、#153（镜像最终化）、#154（Chart/K8s/Compose）、#155（运维文档）、#156（发布/SBOM/签名）、#157（许可/脱敏）必须按规范 §6–§9 转化为测试与实现；在这些落地前对应能力不可用，基线仅文档与 `internal/opsbaseline` 常量测试。
- 镜像体积与临时卷容量需覆盖 Helm/Trivy 二进制、镜像归档与扫描输出；Trivy 离线 DB 需每副本预置并监控新鲜度；Helm 写操作最坏耗时受 `CONTAINIX_HELM_TIMEOUT+30s` 约束且故障可能留下 `unknown` 需人工核对。
- SQLite 在线备份需维护工具与本地临时空间，恢复必须成对处理 WAL/SHM 与共享存储；PostgreSQL 需配套原生/PITR 工具与演练；密钥环丢失风险由单独离线备份与恢复演练缓解。
- 草案待评审：Helm/Trivy 精确版本升级策略、Trivy `NextUpdate` 过期判定/是否允许过期扫描、镜像归档传输方式、SBOM 格式/签名工具与 PostgreSQL 支持矩阵见规范 §10。

## 来源

- 规范与项目内决策：[部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md)、[非功能能力决策表](../specs/non-functional-decisions.md)、[功能-页面-API 对齐矩阵](../specs/feature-page-api-matrix.md)、[Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md)、[数据模型](../data-model.md)、ADR 0014/0015/0021/0022。
- Helm v4.3.3（2026-12-06 发布）：https://github.com/helm/helm/releases/tag/v4.3.3 · https://helm.sh/docs/helm/helm/ · 入口退出码 `cmd/helm/helm.go`、版本 `pkg/cmd/version.go`（2026-12-25 查阅）。
- Trivy v0.77.0（2026-12-01 发布）：https://github.com/aquasecurity/trivy/releases/tag/v0.77.0 · https://github.com/aquasecurity/trivy/tree/v0.77.0/docs/guide （CLI/离线/DB/缓存/报告）· `cmd/trivy/main.go`、`pkg/commands/operation/operation.go`、`pkg/types/report.go`、`pkg/types/version.go`（2026-12-25 查阅）。
- SQLite：WAL https://www.sqlite.org/wal.html · Online Backup API https://www.sqlite.org/backup.html · `VACUUM INTO` https://www.sqlite.org/lang_vacuum.html （2026-12-25 查阅）。
- PostgreSQL 18：`pg_dump` https://www.postgresql.org/docs/18/app-pgdump.html · `pg_dumpall` https://www.postgresql.org/docs/18/app-pg-dumpall.html · `pg_restore` https://www.postgresql.org/docs/18/app-pgrestore.html · `pg_basebackup` https://www.postgresql.org/docs/18/app-pgbasebackup.html · 连续归档/PITR https://www.postgresql.org/docs/18/continuous-archiving.html · libpq service 文件 https://www.postgresql.org/docs/18/libpq-pgservice.html · `.pgpass`/`PGPASSFILE` https://www.postgresql.org/docs/18/libpq-pgpass.html （2026-12-25 查阅）。
- Docker/Distroless：多阶段构建 https://docs.docker.com/build/building/multi-stage/ · Dockerfile 参考 https://docs.docker.com/reference/dockerfile/ · Docker Engine 安全 https://docs.docker.com/engine/security/ · Distroless https://github.com/GoogleContainerTools/distroless （2026-12-25 查阅）。
