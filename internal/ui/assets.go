package ui

import (
	"encoding/json"
	"fmt"

	"github.com/imleafz/containix/internal/core"
)

// Assets 是页面引用的本地静态入口 URL（由服务端注入模板，禁止硬编码/外链）。
type Assets struct {
	JS  string
	CSS string
}

// Manifest 是 #46 内容哈希资产清单的形状（键顺序固定，UTF-8，末尾换行）。
type Manifest struct {
	AppCSS string `json:"app.css"`
	AppJS  string `json:"app.js"`
}

const (
	manifestPath       = "static/generated/manifest.json"
	legacyCSSPath      = "/static/app.css"
	legacyJSPath       = "/static/app.js"
	GeneratedDir       = "/static/generated/"
	BrandingFilePrefix = "/files/branding/"
)

// DefaultAssets 在过渡期读取内容哈希清单；清单尚未生成时回退到固定路径
// /static/app.css 与 /static/app.js（#46 将把清单设为强制并移除固定路径回退）。
func DefaultAssets() Assets {
	if m, err := ManifestAssets(); err == nil {
		return m
	}
	return Assets{JS: legacyJSPath, CSS: legacyCSSPath}
}

// ManifestAssets 严格读取嵌入清单；缺失/非法/非同源路径时返回错误（fail-closed）。
func ManifestAssets() (Assets, error) {
	data, err := Static.ReadFile(manifestPath)
	if err != nil {
		return Assets{}, fmt.Errorf("ui: missing asset manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Assets{}, fmt.Errorf("ui: invalid asset manifest: %w", err)
	}
	a := Assets{JS: m.AppJS, CSS: m.AppCSS}
	if err := a.Validate(); err != nil {
		return Assets{}, err
	}
	return a, nil
}

// Validate 校验资产 URL 为同源相对路径且不指向外部资源。
func (a Assets) Validate() error {
	if a.JS == "" || a.CSS == "" {
		return fmt.Errorf("ui: empty asset URL")
	}
	for _, u := range []string{a.JS, a.CSS} {
		if _, err := core.ValidateReturnTo(u); err != nil {
			return fmt.Errorf("ui: unsafe asset URL %q: %w", u, err)
		}
	}
	return nil
}
