//go:build darwin

package storage

// openReadNoFollow 在 macOS 上使用逐级 openat+O_NOFOLLOW 打开子目录与最终文件，
// 消除 Lstat 后替换符号链接的 TOCTOU 窗口。
func openReadNoFollow(rootFD int, rel string) (int, error) {
	return openReadStepwise(rootFD, rel)
}
