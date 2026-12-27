// Package storage 实现共享 STORAGE_DIR 上的文件存储与路径安全基础（issue #69）。
//
// 本包只负责受控的相对对象键、原子写入、路径包含与符号链接拒绝、受控读取
// 以及上传图像校验；不实现 HTTP 路由、授权/审计持久化或 UI（由 #52/#70/#121/#122
// 等承接）。数据库与 schema 只保存相对对象键，绝不保存宿主绝对路径。
//
// # 目录布局与对象键
//
// STORAGE_DIR 下按用途分为固定子目录：
//
//   - avatars/：用户头像（PNG/JPEG；读取需已认证会话）
//   - branding/：品牌 Logo（PNG/JPEG；公开只读）
//   - login-background/：登录背景（PNG/JPEG；公开只读）
//   - audit-exports/：审计导出产物（CSV/JSON/NDJSON；需业务授权）
//
// 对象键固定为“子目录/UUIDv7.扩展名”，仅由 GenerateObjectKey 生成并经
// ParseObjectKey/ValidateObjectKey 严格校验；不接受调用方拼接的用户路径。
// 文件权限固定为 0640，布局目录为 0750，临时文件位于目标同目录。
//
// # 原子写入与并发
//
// Put/写路径的顺序为：同目录唯一临时文件（O_CREAT|O_EXCL|O_NOFOLLOW）→ 写入并
// 强制上限 → fchmod 0640 → fsync 文件 → 关闭 → 无覆盖原子发布（Linux
// renameat2(RENAME_NOREPLACE) / macOS renameatx_np(RENAME_EXCL)，不可用时回退
// linkat+unlinkat）→ fsync 目录。任何失败路径都清理临时文件与未完成发布的半成品；
// 已存在的目标键返回 ErrAlreadyExists，绝不覆盖。服务层应在数据库事务提交失败后
// 尽力调用 Delete 清理孤儿对象（ADR 0014）。
//
// # 路径安全与 TOCTOU
//
// Linux/macOS 上所有读写删都通过已打开的 STORAGE_DIR 根目录 fd 进行操作：读取优先
// 使用 Linux openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)，其余情况等价使用逐级
// openat+O_NOFOLLOW 打开子目录与最终文件；目录遍历和最终组件均拒绝符号链接、目录
// 替换、绝对路径、..、NUL/控制字符、反斜杠与设备/非普通文件，从根源上消除
// Lstat 后替换的 TOCTOU 窗口。os.OpenRoot 仅作为额外的根包含/词法防线，不单独
// 依赖其安全属性（它会跟随根内符号链接）。其他平台提供基于 os.Root + 逐组件
// Lstat 的编译兼容回退实现，安全性弱于 Linux/macOS 路径。公共代码不使用 unsafe。
//
// 最终文件以 O_NONBLOCK|O_NOCTTY|O_NOFOLLOW 打开并立即 fstat 检查普通文件类型，
// FIFO/设备文件即使在校验后被替换也会立即返回 ErrNotRegular，不会在持有
// Store 读锁或就绪探测锁期间阻塞。
//
// 受控读取分为 ReadObject（有界读入并返回服务端 Content-Type 与强 ETag）与
// OpenObject（同一鉴权回调校验下的流式 io.ReadSeekCloser）；底层 Open 仅做
// 对象键与路径安全校验、不执行鉴权，仅供已完成鉴权的内部/服务层调用，不得
// 用于绕过公开/已认证/资源授权回调。其他平台为基于 os.Root + 逐组件 Lstat 的
// 编译兼容弱回退，不保证消除 TOCTOU；生产路径以 Linux/macOS 的 no-follow fd
// 实现为准。
//
// 所有公开错误均为不包含宿主路径或对象路径的哨兵错误（可用 errors.Is 判断），
// 调用方不得在日志/响应中附加内部路径。
//
// # 上传校验
//
// 头像、Logo 与登录背景分别使用安全基线 §7.2 的常量与 ValidateImage/ImageValidator：
// 魔数识别仅 PNG/JPEG、拒绝 APNG/动画/SVG/GIF/WebP、先 DecodeConfig 检查单边与
// 总像素上限并限制解码并发、完整解码后按原格式重编码剥离元数据/附加块，输出
// 大小仍受上传上限约束。大小超限返回 ErrTooLarge（对应 413），其余图像校验失败
// 返回 ErrInvalidImage 系列（对应 422）。
//
// # 共享存储约束与写探测协同
//
// STORAGE_DIR 的默认路径、HA/多进程显式绝对非默认路径校验与启动可写检查由
// internal/config 负责；无法在进程内验证共享卷是否被所有副本可见，运维需配置
// 真实共享卷（NFS/PVC RWX 等）。/ready 的写探测复用本包 ProbeDir（唯一探测文件 →
// fsync → 读回校验 → 删除，失败清理且不泄露路径），/health 不受影响；写探测只
// 证明当前挂载点可写，不证明跨副本一致。多副本必须采用成对一致性备份（ADR 0014
// 与部署基线 §7.4）。
package storage
