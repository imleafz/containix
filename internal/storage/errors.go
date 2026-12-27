package storage

import (
	"errors"
	"fmt"
)

// 所有公开 API 只返回本文件定义的哨兵错误（或其包装），绝不附加宿主路径。
var (
	// ErrInvalidRoot 表示 STORAGE_DIR/探测目录参数非法或不可用。
	ErrInvalidRoot = errors.New("storage: invalid storage root")
	// ErrClosed 表示 Store 已关闭。
	ErrClosed = errors.New("storage: store closed")
	// ErrInvalidArgument 表示调用参数非法（如 nil reader、非正大小上限）。
	ErrInvalidArgument = errors.New("storage: invalid argument")
	// ErrUnsafePath 表示路径包含或词法安全校验失败（..、绝对路径、控制字符、反斜杠等）。
	ErrUnsafePath = errors.New("storage: unsafe path")
	// ErrSymlink 表示任一级组件为符号链接（同时属于 ErrUnsafePath）。
	ErrSymlink = fmt.Errorf("%w: symbolic link rejected", ErrUnsafePath)
	// ErrInvalidKey 表示对象键不符合固定模式（子目录/UUIDv7.扩展名）。
	ErrInvalidKey = errors.New("storage: invalid object key")
	// ErrNotFound 表示对象不存在。
	ErrNotFound = errors.New("storage: object not found")
	// ErrAlreadyExists 表示目标对象键已存在（不覆盖）。
	ErrAlreadyExists = errors.New("storage: object already exists")
	// ErrNotRegular 表示路径不是普通文件（目录、设备、FIFO 等）。
	ErrNotRegular = errors.New("storage: object is not a regular file")
	// ErrTooLarge 表示上传或对象内容超过大小上限。
	ErrTooLarge = errors.New("storage: content exceeds size limit")
	// ErrIO 表示存储 I/O 失败（错误文本仅含安全分类，不含宿主路径）。
	ErrIO = errors.New("storage: storage operation failed")
	// ErrAccessDenied 表示受控读取的鉴权回调缺失或拒绝访问。
	ErrAccessDenied = errors.New("storage: read access denied")
	// ErrInvalidImage 是全部图片校验失败的基错误（对应 422）。
	ErrInvalidImage = errors.New("storage: invalid image")
	// ErrUnsupportedImage 表示非允许的图片类型（SVG/GIF/WebP 等）。
	ErrUnsupportedImage = fmt.Errorf("%w: unsupported image type", ErrInvalidImage)
	// ErrAnimatedImage 表示检测到动画图片（如 APNG）。
	ErrAnimatedImage = fmt.Errorf("%w: animated image rejected", ErrInvalidImage)
	// ErrImageDimensions 表示图片单边或总像素超过限制。
	ErrImageDimensions = fmt.Errorf("%w: image dimensions exceed limits", ErrInvalidImage)
)
