// 包 config 从环境变量加载运行时配置。
package config

import (
	"fmt"
	"os"
)

// Config 是骨架阶段的最小服务端配置。
type Config struct {
	Addr    string
	DataDir string
}

// Load 读取环境变量，并为本地开发提供默认值。
func Load() (Config, error) {
	cfg := Config{
		Addr:    envOr("CONTAINIX_ADDR", ":8090"),
		DataDir: envOr("CONTAINIX_DATA_DIR", ".tmp/data"),
	}
	if cfg.Addr == "" {
		return Config{}, fmt.Errorf("CONTAINIX_ADDR must not be empty")
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
