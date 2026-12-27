// 命令 tools/openapigen：从 Go 路由契约描述符生成确定性 docs/openapi/openapi-v1.json。
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
)

func main() {
	write := flag.String("write", "", "将生成的 OpenAPI JSON 写入指定路径（默认输出到 stdout）")
	flag.Parse()

	routes, err := ProductionRoutes()
	if err != nil {
		fail("load production routes: %v", err)
	}
	data, err := contract.BuildDocument(routes)
	if err != nil {
		fail("build OpenAPI document: %v", err)
	}
	if *write == "" {
		_, _ = os.Stdout.Write(data)
		return
	}
	if err := os.MkdirAll(dirOf(*write), 0755); err != nil {
		fail("mkdir: %v", err)
	}
	if err := os.WriteFile(*write, data, 0644); err != nil {
		fail("write %s: %v", *write, err)
	}
	fmt.Printf("openapigen: wrote %s (%d bytes, %d routes)\n", *write, len(data), len(routes))
}

// ProductionRoutes 返回与生产服务一致的公开路由元数据（api/sse/ws/machine）。
func ProductionRoutes() ([]httpx.RouteMeta, error) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := server.RegisterAPIRoutes(reg); err != nil {
		return nil, err
	}
	return reg.Snapshot(), nil
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return "."
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "openapigen: "+format+"\n", args...)
	os.Exit(1)
}
