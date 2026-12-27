//go:build !linux && !darwin && unix

package storage

import "syscall"

// openReadFlagsFallback 在非 Linux/macOS 的 Unix 回退路径上避免以阻塞方式打开 FIFO。
const openReadFlagsFallback = syscall.O_NONBLOCK | syscall.O_NOCTTY
