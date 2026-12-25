package server

import "github.com/imleafz/containix/internal/ui"

func internalTestAssets() ui.Assets {
	return ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
	}
}
