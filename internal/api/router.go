// 包 api 注册版本化 JSON API。
// 页面与 API 共用 service 层，handler 不得复制业务逻辑。
package api

import (
	"encoding/json"
	"net/http"

	"github.com/imleafz/containix/internal/version"
)

// Register 把 API 路由挂到 /api/v1 下。
func Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]string{"version": version.Version})
	})
}
