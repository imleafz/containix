package app_test

import (
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/ui"
)

// appTestOptions 注入不依赖构建产物的页面资产夹具（干净检出可运行）。
func appTestOptions() []server.Option {
	return []server.Option{server.WithAssets(ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
	})}
}
