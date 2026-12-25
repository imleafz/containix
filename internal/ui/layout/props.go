package layout

import (
	"encoding/json"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// NavItem / NavSection 是访问面驱动的导航展示模型（模板不做权限判定）。
type NavItem struct {
	ID     string
	Label  string
	Href   string
	Active bool
}

type NavSection struct {
	ID    string
	Title string
	Items []NavItem
}

// BreadcrumbItem 是面包屑节点；Href 为空表示当前页。
type BreadcrumbItem struct {
	Label string
	Href  string
}

// UserMenu 是已认证用户的展示信息（不含秘密/令牌）。
type UserMenu struct {
	DisplayName  string
	ProfileHref  string
	LogoutAction string
}

// ShellProps 是 AppShell/AuthShell 的唯一参数；所有输入由 handler 侧 ViewModel 构造。
type ShellProps struct {
	Nonce        string
	Title        string
	Locale       string
	Theme        Theme
	Brand        BrandProps
	CSRF         string
	Assets       ui.Assets
	CurrentPath  string
	NavSections  []NavSection
	Breadcrumbs  []BreadcrumbItem
	User         *UserMenu
	InitialToast *primitive.ToastProps
}

// HXHeadersJSON 生成 <body hx-headers:inherited> 使用的 JSON 对象；
// 本规范选定 hx-headers:inherited 而非 <meta name="csrf-token">，同一页面不双写。
func HXHeadersJSON(csrf string) string {
	if csrf == "" {
		return ""
	}
	data, err := json.Marshal(struct {
		CSRFToken string `json:"X-CSRF-Token"`
	}{CSRFToken: csrf})
	if err != nil {
		return ""
	}
	return string(data)
}

func titleOrDefault(p ShellProps) string {
	if p.Title != "" {
		return p.Title + " · " + p.Brand.SystemName
	}
	return p.Brand.SystemName
}

func safeReturnPath(raw string) string {
	if raw == "" {
		return "/"
	}
	clean, err := core.ValidateReturnTo(raw)
	if err != nil || clean == "" {
		return "/"
	}
	return clean
}
