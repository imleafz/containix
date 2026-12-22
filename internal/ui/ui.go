// 包 ui 包含服务端渲染模板与内嵌静态资源。
package ui

import "embed"

// Static 是 `mise run assets` 生成的 JS/CSS 资源。
//
//go:embed static
var Static embed.FS
