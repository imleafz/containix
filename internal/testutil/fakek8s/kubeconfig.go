package fakek8s

import (
	"encoding/base64"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// KubeconfigOptions 控制生成的 kubeconfig 内容。
type KubeconfigOptions struct {
	// Token 写入 users[].user.token；为空默认 "fake-k8s-token"。
	Token string
	// CA 是 PEM 证书；非空时写入 certificate-authority-data。
	CA []byte
	// InsecureSkipTLSVerify 在 CA 为空时写入 insecure-skip-tls-verify: true。
	InsecureSkipTLSVerify bool
	// Namespace 可选，写入 context.namespace。
	Namespace   string
	ClusterName string
	UserName    string
	ContextName string
}

func kubeYAMLString(s string) string {
	return strconv.Quote(s)
}

// Kubeconfig 生成指向 serverURL 的标准 kubeconfig YAML（可被 client-go/kubectl 解析）。
func Kubeconfig(serverURL string, opts KubeconfigOptions) []byte {
	serverURL = strings.TrimSpace(serverURL)
	if serverURL == "" {
		serverURL = "http://127.0.0.1:8080"
	}
	token := opts.Token
	if token == "" {
		token = "fake-k8s-token"
	}
	cluster := opts.ClusterName
	if cluster == "" {
		cluster = "fake"
	}
	user := opts.UserName
	if user == "" {
		user = "fake-user"
	}
	contextName := opts.ContextName
	if contextName == "" {
		contextName = "fake-context"
	}
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Config\n")
	b.WriteString("preferences: {}\n")
	b.WriteString("clusters:\n")
	b.WriteString("- name: " + kubeYAMLString(cluster) + "\n")
	b.WriteString("  cluster:\n")
	b.WriteString("    server: " + kubeYAMLString(serverURL) + "\n")
	if len(opts.CA) > 0 {
		b.WriteString("    certificate-authority-data: " + kubeYAMLString(base64.StdEncoding.EncodeToString(opts.CA)) + "\n")
	} else if opts.InsecureSkipTLSVerify {
		b.WriteString("    insecure-skip-tls-verify: true\n")
	}
	b.WriteString("users:\n")
	b.WriteString("- name: " + kubeYAMLString(user) + "\n")
	b.WriteString("  user:\n")
	b.WriteString("    token: " + kubeYAMLString(token) + "\n")
	b.WriteString("contexts:\n")
	b.WriteString("- name: " + kubeYAMLString(contextName) + "\n")
	b.WriteString("  context:\n")
	b.WriteString("    cluster: " + kubeYAMLString(cluster) + "\n")
	b.WriteString("    user: " + kubeYAMLString(user) + "\n")
	if opts.Namespace != "" {
		b.WriteString("    namespace: " + kubeYAMLString(opts.Namespace) + "\n")
	}
	b.WriteString("current-context: " + kubeYAMLString(contextName) + "\n")
	return []byte(b.String())
}

// WriteKubeconfig 把 Kubeconfig 以 0600 权限写入 path 并返回 path。
func WriteKubeconfig(t testing.TB, path, serverURL string, opts KubeconfigOptions) string {
	t.Helper()
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("fakek8s: mkdir kubeconfig dir: %v", err)
		}
	}
	if err := os.WriteFile(path, Kubeconfig(serverURL, opts), 0o600); err != nil {
		t.Fatalf("fakek8s: write kubeconfig %s: %v", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("fakek8s: stat kubeconfig: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("fakek8s: kubeconfig mode = %o, want 600", info.Mode().Perm())
	}
	return path
}

// CACertPEM 返回 httptest TLS server 的自签证书 PEM（用于 KubeconfigOptions.CA）。
func CACertPEM(srv *httptest.Server) []byte {
	if srv == nil || srv.Certificate() == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}
