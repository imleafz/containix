package config

import (
	"strings"

	"github.com/imleafz/containix/internal/opsbaseline"
)

// allowedFileEnvs 列出合法的文件路径变量：四个派生秘密 _FILE、
// 三个显式路径变量与 Agent 显式证书/凭据路径变量（由 #76 解析）。
var allowedFileEnvs = map[string]bool{
	opsbaseline.EnvDatabaseURLFile:     true,
	opsbaseline.EnvInternalTokenFile:   true,
	opsbaseline.EnvMetricsTokenFile:    true,
	opsbaseline.EnvPprofTokenFile:      true,
	opsbaseline.EnvTLSCertFile:         true,
	opsbaseline.EnvTLSKeyFile:          true,
	opsbaseline.EnvKeyringFile:         true,
	"CONTAINIX_AGENT_CREDENTIAL_FILE":  true,
	"CONTAINIX_AGENT_DOCKER_TLS_CA":    true,
	"CONTAINIX_AGENT_DOCKER_TLS_CERT":  true,
	"CONTAINIX_AGENT_DOCKER_TLS_KEY":   true,
	"CONTAINIX_AGENT_APISERVER_TLS_CA": true,
}

// checkUnsupportedSecretFiles 拒绝未授权的 <VAR>_FILE 派生变量，防止静默忽略秘密文件注入。
func checkUnsupportedSecretFiles(env map[string]string) error {
	for k := range env {
		if strings.HasPrefix(k, "CONTAINIX_") && strings.HasSuffix(k, "_FILE") && !allowedFileEnvs[k] {
			return invalid(k, "unknown _FILE variable; only DATABASE_URL, INTERNAL_TOKEN, METRICS_TOKEN and PPROF_TOKEN support _FILE injection")
		}
	}
	return nil
}
