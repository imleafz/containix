package app_test

import (
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/opsbaseline"
)

func TestAppCryptoStartupWithKeyringAndNoKeyringPath(t *testing.T) {
	material := make([]byte, 32)
	for i := range material {
		material[i] = byte(50 + i)
	}
	matB64 := base64.RawURLEncoding.EncodeToString(material)
	content := `{"version":1,"keys":[{"id":"env-app","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":"` + matB64 + `","created_at":"2026-01-01T00:00:00Z"}]}`
	path := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, _, buf := setupApp(t, map[string]string{opsbaseline.EnvKeyringFile: path})
	suite := a.CryptoSuite()
	if suite.ProviderID() != crypto.StandardProviderID {
		t.Fatalf("provider=%q", suite.ProviderID())
	}
	ctx := "containix:v1:user_totp.secret_encrypted:user-app"
	raw, err := suite.Encrypt([]byte("app-secret"), ctx)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := suite.Decrypt(raw, ctx)
	if err != nil || string(got) != "app-secret" {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
	logs := buf.String()
	if !strings.Contains(logs, `"event":"crypto.initialized"`) {
		t.Fatalf("missing crypto startup log: %s", logs)
	}
	if !strings.Contains(logs, `"provider":"standard"`) || !strings.Contains(logs, "aes-256-gcm") ||
		!strings.Contains(logs, "env-app") || !strings.Contains(logs, "primary") {
		t.Fatalf("startup log missing provider/alg/key summary: %s", logs)
	}
	if strings.Contains(logs, matB64) || strings.Contains(logs, "app-secret") {
		t.Fatalf("startup log leaked secret: %s", logs)
	}

	// 无密钥开发路径仍可构造与启动：基础能力可用，信封写 fail-closed。
	noKey, _, _, _ := setupApp(t, nil)
	if noKey.CryptoSuite().ProviderID() != crypto.StandardProviderID {
		t.Fatal("no-keyring app did not use standard provider")
	}
	if _, err := noKey.CryptoSuite().Encrypt([]byte("x"), ctx); !errors.Is(err, crypto.ErrKeyringMissing) {
		t.Fatalf("no-keyring Encrypt error=%v, want ErrKeyringMissing", err)
	}
}

func TestAppNewFailsClosedOnInvalidKeyring(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keyring.json")
	valid := `{"version":1,"keys":[{"id":"env-app","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `","created_at":"2026-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(map[string]string{
		opsbaseline.EnvDataDir:     dir,
		opsbaseline.EnvAddr:        "127.0.0.1:0",
		opsbaseline.EnvWorkerAddr:  "127.0.0.1:0",
		opsbaseline.EnvKeyringFile: path,
	})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	// 配置校验后文件被替换为非法内容：组合根必须重新 fail-closed 拒绝启动。
	bad := `{"version":1,"keys":[{"id":"env-app","purpose":"envelope","alg":"aes-256-gcm","state":"retired","material":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `","created_at":"2026-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, err := app.New(cfg, app.NewLogger(io.Discard, cfg.LogLevel, cfg.Role), appTestOptions()...); err == nil {
		_ = a
		t.Fatal("app.New accepted invalid keyring")
	} else if strings.Contains(err.Error(), base64.RawURLEncoding.EncodeToString(make([]byte, 32))) {
		t.Fatalf("app.New error leaked material: %v", err)
	}
}
