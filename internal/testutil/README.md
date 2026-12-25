# `internal/testutil` 测试基础设施

> 仅测试代码引用；不进入 `cmd/containix`、`cmd/containix-agent` 或生产二进制。全部纯 Go 标准库、`CGO_ENABLED=0` 可编译测试、无 `unsafe`、无新增依赖（E2E 复用已锁定的 `chromedp` 0.24.8）。决策与边界见 [ADR 0029](../../docs/zh-CN/adr/0029-test-infrastructure-fakes-and-chromedp-harness.md)，门禁见 [门禁](../../docs/zh-CN/dev/gates.md)，总览见 [测试](../../docs/zh-CN/dev/testing.md)。

## 包一览

| 包 / 位置 | 作用 | 最小用法 | 主要下游 |
| --- | --- | --- | --- |
| `testdb` | SQLite 临时文件库（禁止 `:memory:`）与 PostgreSQL 独立 schema 隔离/清理 | `testdb.SQLite(t)` / `testdb.Postgres(t)` / `testdb.EachDialect(t, fn)` / `db.Open(t)` | #44/#47/#49/#66/#81/#99/#107 等双方言测试 |
| `testkeys` | 固定/随机测试密钥环、固定信封/MAC 向量、0600 密钥环文件与上下文加解密 helper | `suite := testkeys.Suite(t)`；`path := testkeys.WriteKeyring(t, testkeys.Keyring())` | #49/#51/#66/#76/#77/#81/#107/#118 |
| `fakedocker` | 线级假 Docker Engine API（HTTP handler + TCP/Unix） | `s := fakedocker.New(...); srv := s.ServeTCP(t)` 或 `u := s.ServeUnix(t)` | #75/#76/#85/#86/#87/#88/#89/#91 |
| `fakek8s` | 假 Kubernetes API server（discovery/CRUD/watch/logs/exec WS/TLS/kubeconfig） | `s := fakek8s.New(...); srv := s.ServeTCP(t)`；`fakek8s.Kubeconfig(srv.URL, opts)` | #107/#108/#109/#110/#111/#112/#113/#114/#117/#118/#119/#120 |
| `fakehelm` | 进程内 `FakeRunner` + 离线构建的假 helm 可执行文件 + Helm 4.3.3 输出模板 | `r := fakehelm.NewFakeRunner()`；`bin := fakehelm.BuildExecutable(t, dir)` | #103/#117/#119/#120 |
| `e2e/harness_test.go` | chromedp 统一启动器、问题收集、失败产物与 `NewAppFixture`/Seed | `f := NewAppFixture(t, ...); b := NewBrowser(t)` | #147–#152 全部浏览器用例 |

单独运行：

```bash
mise run test-testutil                                      # go test ./internal/testutil/...
go test ./internal/testutil/...                             # 不依赖 Docker/K8s/Helm/Chrome
CGO_ENABLED=1 go test -race ./internal/testutil/... ./e2e   # race（e2e 无 CONTAINIX_E2E 时跳过）
CONTAINIX_TEST_POSTGRES_DSN='postgres://containix:containix@127.0.0.1:55432/containix_test?sslmode=disable' \
  go test ./internal/testutil/testdb -v                     # 本地 PG 隔离/清理验证（先 mise run db-up）
mise run test-e2e                                           # 构建 Web 资源后以 CONTAINIX_E2E=1 运行真实 Chrome
```

## `testdb`

- `SQLite(t)`：固定返回 `t.TempDir()/containix.db` 路径（**禁止 `:memory:`**），`Open(t, opts...)` 打开并 `Initialize` 完整 schema，清理时关闭；临时目录由 testing 自动删除。
- `Postgres(t)`：读取 `CONTAINIX_TEST_POSTGRES_DSN`；**缺失时 `t.Skipf`**（不失败）、非法 DSN 或缺少非空数据库名（URL 路径段或 `dbname` 查询参数）`t.Fatalf`；每个测试创建 `containix_test_<12hex>` 随机 schema，连接串通过 `search_path` 绑定，清理时 `DROP SCHEMA IF EXISTS ... CASCADE`（清理连接/删除失败通过 `t.Errorf` 报错）。`PostgresConfigured()` 报告是否设置 DSN；`SchemaName()/DSN()` 便于断言与原始连接（`DSN()` 已含 `search_path` 参数）。
- `EachDialect(t, fn)` 依次运行 `sqlite` 与 `postgres` 子测试；`DB.Open(t)` 初始化 store 并注册 `Close`。
- 并发隔离已由 `testdb_test.go` 证明（4 路并行 schema、同名表只在本 schema 可见、public 无泄漏、清理后 `pg_namespace` 无残留、SQLite 临时目录清理）。CI `go` job 的 PostgreSQL service 提供 `CONTAINIX_TEST_POSTGRES_DSN`。

## `testkeys`

- 固定公开测试常量（**不是生产秘密**）：`EnvelopePrimaryID`、`EnvelopeSecondaryID`、`EnvelopeRetiredID`、`AnchorPrimaryID`、`CursorPrimaryID`、`Material(seed)`；`Keyring()` 每次返回独立副本，可直接 `crypto.ValidateKeyring`/`NewDefaultSuite` 加载。
- `Suite(t)` / `SuiteFor(t, kr)` / `Provider(t)`：基于 `internal/crypto` 标准 provider 与 v1 信封构造。
- `RandomKeyring(t)` / `RandomKeyringWithPrefix(t, prefix)`：经 `crypto.GenerateKeyringKey` 生成随机材料（每次不同，可用于验证不串密钥）。
- `WriteKeyring(t, kr)`：把严格 JSON 以 0600 写入新临时目录并返回路径（可用于 `CONTAINIX_KEYRING_FILE`、`crypto.NewDefaultSuite(path)`、`internal/config` 密钥环测试）。
- `Encrypt/Decrypt(t, suite, ..., table, column, recordKey)`：按 `crypto.EnvelopeContext` 绑定上下文；`MarshalKeyring(t, kr)` 输出严格 JSON。
- 固定向量：`FixedEnvelopes`（固定密文/上下文/明文，回归 v1 信封严格解析与 AAD 绑定）与 `FixedMACs`（`audit_anchor`/`cursor` 固定 HMAC-SHA256，`DecodeMAC` 解码）。测试验证篡改密文/MAC、上下文不匹配、错误用途/未知 key_id 均失败。
- 禁止在测试中写入真实密钥/私有算法材料；`tools/cryptocheck` 仍必须通过。

## `fakedocker`

```go
s := fakedocker.New(
    fakedocker.WithAPIVersion("1.47"),
    fakedocker.WithImages(fakedocker.Image{RepoTags: []string{"nginx:latest"}}),
    fakedocker.WithContainers(fakedocker.Container{Name: "web", Image: "nginx:latest", Running: true}),
)
srv := s.ServeTCP(t)                  // httptest TCP；测试清理自动 Close
u := s.ServeUnix(t)                   // Unix socket；u.URL=unix://...，u.Client() 走 unix
client := srv.Client()
```

- 路由：`/_ping`、`/version`、`/info`、`/events`、`/containers/...`、`/images/...`、`/networks/...`、`/volumes/...`、`/exec/...`；所有路径可带 `/v1.xx` 前缀（过新/过旧返回 400 Docker 错误 JSON）。`Handler()` 可直接挂到自有 server；`Handle/HandleFunc(pattern, h)` 注册自定义路由（在版本规范化、审计与故障注入之后执行），用于 #75/#76 的原始流/101 透传等自定义场景。
- 容器：`GET /containers/json?all=&filters=`（label/name/id/status/ancestor）、`POST /containers/create?name=`（镜像不存在 404、重名 409、缺镜像 400；解析 `HostConfig.Binds`/`Mounts` 到 Mounts，使卷删除 409 对 API 创建的容器生效）、`GET /containers/{ref}/json`（id/名称/短 id）、`POST start/stop/restart/kill/pause/unpause`（重复/非法状态用 304/409 模拟真实语义）、`POST rename?name=`、`DELETE ?force=`、`POST prune`、`GET logs`（`stdout/stderr/tail/timestamps/follow`，非 TTY 为 8 字节头多路复用帧、TTY 为 raw，逐行 Flush 分块；`WithContainers` 可设 `LogChunkDelay`；`AppendLog(ref, stream, text)` 追加并唤醒 follow）、`GET stats`（合成 JSON，`stream=false` 单次/`stream=true` 周期）、`POST exec`、`POST attach`（hijack 回显）。容器删除会移除 `logWaiters` 映射条目；`Close()` 关闭并清空 `logWaiters`、唤醒已有 follow 并使其退出；`Close` 后新 follow 返回 503 且不登记 waiter（`logWaitLocked` 在 closed 时返回已关闭通道）。
- 镜像：`GET /images/json`、`GET /images/{name}/json`（tag/`repo:tag`/digest/ID/短 ID，名称可含 `/`）、`POST /images/create?fromImage=&tag=`（流式 JSON 进度）、`POST /images/{name}/tag?repo=&tag=`、`GET /images/{name}/get`、`DELETE /images/{name}?force=`、`POST /images/prune`。删除语义（Moby 语义子集）：删除路径统一解析 tag 或 digest 引用（含 `@` 按 RepoDigests 匹配、无 tag 归一化 `:latest`），仅移除对应 RepoTags/RepoDigests 条目并只报该 `Untagged`；只要两者仍有任一引用就保留镜像，最后一个引用被移除时才删除镜像并追加 `Deleted`（被容器使用且未 `force` → 409 且不改动）；按镜像 ID/短 ID 删除未 `force` 时引用数（RepoTags+RepoDigests）>1 返回 409 `referenced in multiple repositories`、被容器占用返回 409 `being used by container`，仅单引用且未使用可直接删除并移除全部 tag/digest 与镜像；`force` 忽略两项检查并清空全部引用后删除（简化：不阻止/标记仍引用它的容器，运行中容器保留原 ImageID）；`dangling` 过滤与 prune 只把 RepoTags 与 RepoDigests 均为空（且未被容器引用）的镜像视为 dangling，prune 跳过仍被容器引用或仍有任意引用的镜像。网络/卷提供列表/创建/检查/删除/prune、connect/disconnect；被使用卷删除 409、有活跃端点网络删除 403。
- 事件：`GET /events?since=&until=&filters=` 返回 NDJSON，`s.Emit(fakedocker.Event{...})` 广播（自动补 Time/TimeNano/Status/ID/Scope）；`s.WaitSubscribers(ctx, n)`、`s.SubscriberCount()`、`s.CloseSubscribers()` 模拟断线；`since` 可回放内存历史，`until` 同时参考注入时钟（`WithClock` 推进后结束流）；`WithAutoEvents(false)` 关闭 CRUD 自动事件。
- 故障注入：
  ```go
  s.FailNext("GET", "/containers/json", 2, 500, "boom")      // 接下来 2 次 500 + Docker 错误 JSON
  s.DelayNext("GET", "/version", 1, 150*time.Millisecond)     // 延迟（客户端取消可中断）
  s.DropNext("GET", "/version", 1)                            // 直接断开连接
  s.Inject(fakedocker.Fault{Method: "GET", PathPrefix: "/version", Status: 200,
      ContentType: "text/plain", Body: "not-json", Headers: map[string]string{"X-Fault": "1"}, Times: -1})
  s.ClearFaults()
  ```
- 请求体读取上限 4 MiB（超出返回 413 Docker 错误 JSON，审计体截断至 1 MiB）。`Fault.Match` 在锁外执行，可在回调内调用 `Requests()` 等方法。
- 审计：`s.Requests()` 返回副本（Time/Method/Path 规范化路径/RawPath/版本/查询/Headers/Body 上限 1 MiB 与 `BodyTruncated`）；`ResetRequests()` 清空。
- Hijack：exec start 与 attach 在请求带 `Connection: Upgrade` + `Upgrade: tcp` 时返回 `HTTP/1.1 101 UPGRADED` 并切换到原始双向流；非 TTY 使用 `application/vnd.docker.multiplexed-stream` 8 字节帧，TTY 使用 raw；保留 Hijack 返回的 `bufio.Reader` 中已缓冲客户端字节；默认回显 stdin→stdout（`WithExecGreeting` 预发数据，`WithExecEcho(false)` 关闭回显）。
- 已知边界：不执行真实容器/进程、不解析 OCI 层、无 swarm/build/plugin/真实 stats/健康检查/真实日志；`/events` 历史全量内存保存，慢订阅者满缓冲丢弃（按 since 重连补拉）；hijack 为回显式不是真实 TTY 语义。`Close()` 幂等，关闭事件订阅、清空并关闭日志等待通道与被劫持连接；Close 后 follow 请求返回 503、不重新写入 `logWaiters`。

## `fakek8s`

```go
s := fakek8s.New(fakek8s.WithVersion("v1.35.0"), fakek8s.WithToken("tok"))
srv := s.ServeTCP(t)                                     // 或 ServeTLS(t) + CACertPEM(srv)
kc := fakek8s.Kubeconfig(srv.URL, fakek8s.KubeconfigOptions{Token: "tok", Namespace: "default"})
path := fakek8s.WriteKubeconfig(t, filepath.Join(t.TempDir(), "kubeconfig"), srv.URL, fakek8s.KubeconfigOptions{Token: "tok"})
```

- Discovery：`/version`（major/minor/gitVersion v1.35.0）、`/api`、`/api/v1`、`/apis`、`/apis/{group}`、`/apis/{group}/{version}`、`/openapi/v2`、`/openapi/v3`、`/healthz|/livez|/readyz`。默认预置 `default`/`kube-system` 命名空间（`WithoutDefaultNamespaces()` 关闭）；`WithObjects(objs...)`/`s.Seed(objs...)` 可直接按 `apiVersion`+`kind`+`metadata.name/namespace` 写入对象（不产生 watch 事件、不写 watch 历史；带选择器的 resourceVersion 回放按对象自身 resourceVersion 过滤 startRV 之后的状态，不把回放起点之后 Seed 的对象视为已存在；Seed 对象不通过历史回放补发 ADDED，可从当前头或 resourceVersion=0 快照看到）。
- 资源表：
  - core v1：`namespaces`、`pods`、`services`、`configmaps`、`secrets`、`serviceaccounts`、`persistentvolumes`、`persistentvolumeclaims`
  - `apps/v1`：`deployments`、`statefulsets`、`daemonsets`、`replicasets`
  - `batch/v1`：`jobs`、`cronjobs`
  - `networking.k8s.io/v1`：`ingresses`
  - `rbac.authorization.k8s.io/v1`：`roles`、`rolebindings`、`clusterroles`、`clusterrolebindings`
- 语义：集合/单项 CRUD、全命名空间 list/watch（如 `/api/v1/pods`、`/apis/apps/v1/deployments`）、`labelSelector`（`=`,`==`,`!=`,`in`,`notin`,存在/不存在）、`fieldSelector`（字段路径等值/不等，如 `metadata.name`、`status.phase`）、`resourceVersion` 全局严格递增（更新带过期 RV → 409）、404/409(`AlreadyExists`)/400/415/422(缺失 name 等) 标准 `Status` 错误体、`dryRun=All`（创建/更新/删除/集合删除不落库）、`generateName`、自动补全 uid/creationTimestamp/resourceVersion/generation、主资源 PUT/PATCH 保留既有 status、`/status` 子资源 GET/PUT/PATCH、`/scale` 子资源（deployments/statefulsets/replicasets）GET/PUT/PATCH、PATCH `application/merge-patch+json` / `application/strategic-merge-patch+json`（按 merge 近似，列表整体替换）/ `application/json-patch+json`（受支持的 RFC 6902 子集，仅 add/replace/remove/test，不支持 copy/move：对象 add/replace；数组 add 在 `[0,len]` 插入并后移、`-` 追加、越界 422；replace/remove 仅针对已有元素、`-`/越界 422；父容器缺失拒绝）。`/scale` PUT/PATCH 同样支持 `dryRun=All`（不写对象/不递增 RV/不发 watch）并校验 `metadata.resourceVersion`（过期 409）；请求体读取上限 4 MiB（超出 413 标准 Status）；`Fault.Match` 在锁外执行。
- Watch：`?watch=true|1` 配合 `resourceVersion`（`0` 先发当前快照 ADDED 再跟新事件；指定 RV 回放该 RV 之后的历史事件；`resourceVersion` 大于当前值（未来 RV）返回 504 `Timeout`（`Too large resource version`，与真实 apiserver storage 语义一致）；省略从当前头开始）、`timeoutSeconds`（默认 300s；到期时若 `allowWatchBookmarks=true` 先发 `BOOKMARK`）与 label/field 选择器；带选择器的 live watch 在对象仍存在但不再匹配时合成 `DELETED`（携带旧匹配对象），重新匹配时发 `ADDED`；按 `resourceVersion` 回放时反推 `startRV` 时刻对象状态（历史 MODIFIED 保存旧对象）重建选择器 matched，并按时间顺序合成同样的 transition（可重放 `ADDED→DELETED` 等序列）；反推后按对象自身 resourceVersion 过滤 startRV 之后的状态（Seed 不产生历史事件，不通过回放补发 Seed 对象的 ADDED，也不把 startRV 之后 Seed 的对象当作已存在）；未来 `resourceVersion` 返回 504 Timeout 且含 `details.causes`（`reason=ResourceVersionTooLarge`）；`s.WatcherCount()`、`s.WaitWatchers(ctx, n)`、`s.DisconnectWatches()` 模拟断线/重启。
- Pod logs：`GET /api/v1/namespaces/{ns}/pods/{pod}/log?container=&follow=&tailLines=&sinceSeconds=&timestamps=&previous=&limitBytes=` 纯文本；先通过 API 创建含 `spec.containers` 的 Pod，再用 `s.SetPodLog(ns, pod, container, lines...)`（自动补行尾换行）、`s.AppendPodLog(ns, pod, container, text)`（唤醒 follow）与 `s.SetPodPreviousLog` 注入日志；多容器未指定 container 或指定不存在 → 400，`previous=true` 无历史 → 400，Pod 不存在 → 404。
- Pod exec：`GET|POST /api/v1/namespaces/{ns}/pods/{pod}/exec?command=...&container=...` 执行最小 WebSocket 升级（`Connection: Upgrade` + `Upgrade: websocket` + `Sec-WebSocket-Key` + `Sec-WebSocket-Version: 13`；支持子协议 `v5.channel.k8s.io` / `v4.channel.k8s.io` / `channel.k8s.io`，在客户端列表中选首个受支持项）；二进制消息首字节为通道（0 stdin → 回显到 1 stdout），支持分片重组（跨帧保留分片状态，ping/pong/close 控制帧可在分片间穿插；控制帧须 FIN 且负载 ≤125 字节，**不套用**数据消息上限，非法控制帧（含未知控制 opcode 0xB-0xF）/协议错误发送 close 1002；跨分片/单帧数据超过上限发送 close 1009）、ping/pong、close；默认单条完整数据消息上限 4 MiB（`WithExecMaxMessageBytes(n)` 可调）；`WithExecGreeting` 预发 stdout 数据、`WithExecEcho(false)` 关闭回显。**不支持 SPDY、resize 生效、真实进程**。
- 鉴权：默认不校验；`WithToken("...")` 后要求 `Authorization: Bearer <token>`（常量时间比较），否则 401 + `WWW-Authenticate: Bearer`。自定义路由：`s.Handle/HandleFunc("GET /custom/path", h)`（在鉴权/审计/故障注入之后、内置路由之前）。
- 故障注入与审计：`Inject(Fault{...})`、`FailNext(method, pathPrefix, n, status, reason, message)`（标准 Status 体）、`DelayNext`、`DropNext`、`ClearFaults`；`Requests()`/`ResetRequests()` 记录方法/路径/查询/头/体（上限 1 MiB）。
- 已知边界：原生不实现 RBAC 授权规则（403 可用 `FailNext(..., 403, "Forbidden", ...)` 或自定义路由模拟；`WithToken` 仅做 401 鉴权）；不实现准入/默认值填充/控制器/调度/GC/真实容器日志；RV 为进程内计数而非 etcd 修订；不校验命名空间存在；主资源 PUT 忽略 status 变更且创建接受 status（便于夹具）；strategic-merge 不做列表按键合并；YAML 协商未实现（始终 JSON）；watch 历史不裁剪、慢 watcher 缓冲满丢弃；不实现 SPDY。`Close()` 幂等，关闭活跃 watch、关闭并清空 pod log `logWaiters`、关闭被劫持连接；`Close` 后新 pod log follow 返回 503 且不登记 waiter（已存在 follow 被唤醒）。

## `fakehelm`

进程内 Runner：

```go
r := fakehelm.NewFakeRunner()
r.On([]string{"version"}, fakehelm.Response{Stdout: fakehelm.VersionShort("")})
r.Once(fakehelm.Rule{ArgsPrefix: []string{"upgrade", "--install"}, Response: fakehelm.Response{Stdout: "ok\n"}})
res, err := r.Run(ctx, fakehelm.Command{Name: "helm", Args: []string{"version", "--short"}, Env: env, Dir: dir})
calls := r.Calls() // 调用记录（副本）
```

- 匹配条件为合取：`Name`（可 basename）、`ArgsPrefix`、`ArgsContain`（任一参数子串）、`ArgsEqual`、`Match(cmd)`；`Match` 在锁外执行（回调内可调用 `Calls()` 等方法）；`Once` 使用后移除；未命中使用 `SetFallback`，否则返回退出码 1 与 `fakehelm: unexpected invocation: ...`。`Response` 可设 `Stdout/Stderr/ExitCode/Delay/Block/StartErr`：`Delay` 与 `Block` 尊重 `ctx`（超时/取消返回 `ctx.Err()`），`StartErr` 模拟启动失败（可用 `fakehelm.ErrSimulatedStart`）。**约定**：非零退出码通过 `Result.ExitCode` 返回且 `error == nil`；`error` 仅用于 ctx 取消/超时与启动失败。

可执行假 Helm（测试真实 `exec.Command`/退出码/超时/信号/环境净化）：

```go
dir := t.TempDir()
bin := fakehelm.BuildExecutable(t, dir)   // 离线构建嵌入源码；无 go 工具链则 t.Skip
logPath := filepath.Join(dir, "calls.jsonl")
cfgPath := fakehelm.WriteConfig(t, filepath.Join(dir, "config.json"), fakehelm.Config{
    Version: fakehelm.DefaultVersion,
    Rules: []fakehelm.ExecRule{
        {ArgsPrefix: []string{"install"}, Response: fakehelm.ExecResponse{Stdout: fakehelm.InstallOutput("demo", "default", "1", "deployed")}},
        {ArgsEqual: []string{"upgrade", "demo"}, Response: fakehelm.ExecResponse{ExitCode: 2, Stderr: "upgrade failed"}},
        {ArgsPrefix: []string{"hang"}, Response: fakehelm.ExecResponse{Hang: true}},
    },
})
cmd := exec.CommandContext(ctx, bin, "version", "--short")
cmd.Env = append([]string{"PATH=/usr/bin:/bin"}, fakehelm.ExecEnv(cfgPath, logPath)...)
// 适配器净化环境时必须显式放行 FAKE_HELM_CONFIG / FAKE_HELM_LOG（或把 LogFile 写入配置）
logs := fakehelm.ReadLog(t, logPath) // Invocation{Time, Argv, Env, Cwd}；Args()/EnvValue(k)
```

- 未配置规则时的内置行为（对齐 Helm 4.3.3 `pkg/cmd/version.go` 与 `internal/version/version.go`）：`version --short` → `v4.3.3+g0123456`；`version --template '{{...}}'` 用 `text/template` 直接执行（可访问 `.Version/.GitCommit/.GitTreeState/.GoVersion/.KubeClientVersion`，**无额外换行**）；无 flag → `version.BuildInfo{Version:"v4.3.3", GitCommit:"...", GitTreeState:"clean", GoVersion:"go1.27.5", KubeClientVersion:"v1.37"}`；其他命令退出 1 + stderr。`Hang` 进程正常响应 SIGTERM/SIGKILL（供进程组/超时清理测试）。`WriteConfig` 对已存在配置文件显式 `chmod 0600`。
- 模板：`VersionShort`、`VersionBuildInfo(version, kubeClientVersion...)`（默认 `DefaultKubeClientVersion="v1.37"`，对应 Helm 4.3.3 go.mod 的 client-go v0.37.2）、`VersionPlain`（无尾部换行）、`ReleaseSummary` + `ListJSON`（`helm list -o json`：`revision` 为字符串、`app_version`）、`HistoryEntry` + `HistoryJSON`。`StatusOutput(ReleaseOutput)` 按 `statusPrinter.WriteTable` 字段顺序输出 NAME/可选 LAST DEPLOYED/NAMESPACE/STATUS/REVISION/可选 CHART/VERSION/APP_VERSION/DESCRIPTION/TEST SUITE（None 或值）/可选 NOTES；`StatusText`/`InstallOutput` 是其固定字段**最小子集**包装（不承诺 RESOURCES、debug VALUES、HOOKS/MANIFEST 等完整 Helm 输出）。
- 真实 Helm 依赖测试不在本包默认路径：下游 #119 等约定以显式环境变量（如 `CONTAINIX_TEST_REAL_HELM=1` 且检测 `helm` 可执行文件，否则 `t.Skip`）门控；#117/#103 适配器测试优先使用本包假二进制与 `FakeRunner`。

## `e2e` chromedp harness（`e2e/harness_test.go`）

```go
func TestExample(t *testing.T) {
    requireE2E(t)                                  // CONTAINIX_E2E!=1 跳过
    f := NewAppFixture(t,
        WithFixtureStore(),                        // SQLite 临时库 + server.WithDB + 临时 STORAGE_DIR（/ready 可测）
        WithFakeDocker(fakedocker.WithImages(...)),// 按需启动 TCP 假服务：f.Docker / f.DockerURL
        WithFakeK8sAuth("tok"),                   // 假 apiserver Bearer 鉴权 + 同 token 写入 f.Kubeconfig（f.K8s / f.K8sURL）
        WithFakeHelm(),                            // f.Helm（FakeRunner）
        WithFixtureSeedTimeout(30*time.Second),     // 默认 30s，每个 SeedFunc 带超时 ctx
        WithFixtureSeed(func(ctx context.Context, f *Fixture) error { /* 种子；当前不写业务表 */ }),
    )
    b := NewBrowser(t)                             // 可加 WithBrowserTimeout/WithBrowserAllowProblem/...
    b.Navigate(f.URL + "/")
    b.WaitVisible("h1")
    b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
    b.Screenshot("example")                        // 写 ../.tmp/screenshots/example.png
    b.AssertNoProblems()                           // 失败时清理阶段自动写 ../.tmp/artifacts/<test>-failure.{png,html,txt}
}
```

- `NewAppFixture` 资产策略：`WithRealAssets()`（缺嵌入资产失败）/`WithSyntheticAssets()`/`WithFixtureAssets(ui.Assets)`；默认优先嵌入真实清单、干净检出回退占位夹具（真实 JS 行为用例应显式 `requireUIAssets(t)+WithRealAssets()`）。`WithServerOptions` 追加 `server.Option`；`WithFixtureRoutes(func(*Fixture, *httpx.Registry) error)` 在默认路由后注册经 `RouteMeta` 校验的路由（可访问 Fixture 假服务；`harness_example_test.go` 的 `TestFixtureKubeconfigAndRoutes` 为示例）；`WithFixtureSeed` 预留种子扩展点，每次调用受 `WithFixtureSeedTimeout`（默认 30s）限制。`WithFakeK8sAuth(token)` 同时开启假 apiserver Bearer 鉴权并把相同 token 写入 `Kubeconfig`；`WithFixtureKubeconfig(opts)` 可自定义 token/CA/namespace 等（与 `WithFakeK8s` 的 token 保持一致）。`Fixture.Client` 带 cookie jar；`Config/Store/URL/Handler` 可直接断言。
- `NewBrowser` 环境开关：`CONTAINIX_E2E=1`（必需，未设置时跳过；设置后若 Chrome/Chromium 缺失、路径错误或启动失败（含首次启动超时看门狗）则测试失败，CI e2e/nightly 会预检 Chrome）、`CONTAINIX_E2E_NO_SANDBOX=1`（追加 chromedp `NoSandbox`，CI/Linux 容器使用）、`CONTAINIX_E2E_HEADFUL=1`（有头调试）、`CONTAINIX_E2E_CHROME_PATH`（指定浏览器路径）。
- 收集与断言：启用 Log/Network 域并注入页面级探针（`securitypolicyviolation`、`error`、`unhandledrejection`）；收集 CSP/安全日志、未捕获异常、`console.error`、HTTP 5xx 与网络加载失败（`net::ERR_ABORTED` 与取消忽略；4xx 如 422/401 属于业务响应，不计为错误）。`Problems()` 返回去重后的未允许问题；`AllowProblem(pattern)` 默认精确匹配完整问题文本，包含 `*` 时按锚定通配符匹配（如 `console.error:*expected*`，不做默认子串匹配；负向用例使用）；`AssertNoProblems()` 显式断言；测试清理阶段对未显式断言的问题自动 `Errorf`；失败自动转储 `../.tmp/artifacts/<test>-failure.{png,html,txt}`。
- 辅助方法：`Navigate/WaitVisible/Click/SetValue/Text/Sleep/Do/EvalString/EvalBool/EvalInt/ActionContext/Screenshot`，自由函数 `evalValue[T](t, ctx, expr)` 供复用 `ActionContext` 的长流程（如 `islands_test.go`）。默认单次动作与首次启动看门狗超时 30s（`WithBrowserTimeout` 可调；`islands` 用 90s）。
- 现有 `smoke_test.go`、`ui_flow_test.go`、`islands_test.go` 已迁移；`harness_example_test.go` 是 Fixture+Store+假服务+Seed+Kubeconfig 可用性+零问题浏览器断言示例，并含无 Chrome 的 `TestFixtureKubeconfigAndRoutes`。

## 与真机测试的边界

- 默认 `mise run verify`/`mise run test` 与 `go test -race ./internal/testutil/... ./e2e` 不依赖真实 Docker daemon、Kubernetes、Helm、Trivy 或 Chrome（浏览器用例在 `CONTAINIX_E2E!=1` 时跳过；设置后 Chrome 缺失/启动失败即失败）。
- 真实 Helm/Trivy 二进制（失败/超时/信号/离线参数/环境净化）、真实 Kubernetes 集群（gated 真实 kubeconfig）、真实 Docker daemon 与真实 Server↔Agent 多进程的验收由下游 #81/#103/#113/#117/#119/#153/#156 等以显式门控环境变量与跳过说明承担；不得用本目录假服务替代这些验收。
- 假服务的语义偏差（如 fakek8s 的 RV 计数/PATCH 近似/无准入、fakedocker 的回显 hijack/合成 stats/事件丢弃策略）已记录在 [ADR 0029](../../docs/zh-CN/adr/0029-test-infrastructure-fakes-and-chromedp-harness.md)；下游扩展时请同步更新测试、文档与必要时 ADR。
