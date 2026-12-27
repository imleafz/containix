package app_test

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
)

func settingsTestStringPtr(v string) *string { return &v }
func settingsTestBoolPtr(v bool) *bool       { return &v }

// TestAppWithStoreIdentityUsesSettingsSecurityProvider 验证组合根将 identity 通过
// WithSecuritySettingsProvider 接入 settings.Service，默认开关、PATCH 初始化与
// 损坏/不可读文档 fail-closed 行为跨模块一致。
func TestAppWithStoreIdentityUsesSettingsSecurityProvider(t *testing.T) {
	cfg, _ := sqliteAppConfig(t, nil)
	st := openAppStore(t, cfg)
	t.Cleanup(func() {
		_ = st.Close()
		_ = cfg.Close()
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.NewWithStore(cfg, log, st, appTestOptions()...)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	settingsSvc := a.Settings()
	identitySvc := a.Identity()
	if settingsSvc == nil || identitySvc == nil {
		t.Fatalf("composition root missing services: settings=%v identity=%v", settingsSvc != nil, identitySvc != nil)
	}
	ctx := context.Background()

	// 缺失 system_settings 行：settings 公开投影与 identity 均默认 registration_enabled=false。
	pub, appErr := settingsSvc.Public(ctx)
	if appErr != nil || pub.RegistrationEnabled {
		t.Fatalf("default public settings = (%+v, %v), want registration_enabled=false", pub, appErr)
	}
	first, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "first@example.com", Password: "correct horse battery staple", DisplayName: "First Admin",
	})
	if appErr != nil || !first.FirstUser {
		t.Fatalf("first user bootstrap = (%+v, %v), want FirstUser", first, appErr)
	}
	_, appErr = identitySvc.Register(ctx, identity.RegisterInput{
		Email: "second@example.com", Password: "correct horse battery staple", DisplayName: "Second",
	})
	if appErr == nil || appErr.Code != core.CodeFeatureDisabled {
		t.Fatalf("second registration with missing row = %v, want FEATURE_DISABLED", appErr)
	}

	// 仅 PATCH system_name 初始化默认文档行：registration_enabled 不得意外变为 true。
	view, appErr := settingsSvc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{SystemName: settingsTestStringPtr("OnlyName")},
		ActorType:       "user", ActorID: "u1", RequestID: "req-1", RouteID: "api.settings.update",
	})
	if appErr != nil {
		t.Fatalf("PATCH system_name only: %v", appErr)
	}
	if view.RegistrationEnabled || view.Security.RegistrationEnabled {
		t.Fatalf("PATCH only system_name flipped registration_enabled: %+v", view)
	}
	pub, appErr = settingsSvc.Public(ctx)
	if appErr != nil || pub.RegistrationEnabled {
		t.Fatalf("public after PATCH only system_name = (%+v, %v)", pub, appErr)
	}
	sec, secErr := settingsSvc.SecuritySettings(ctx)
	if secErr != nil || sec != (identity.SecuritySettings{}) {
		t.Fatalf("SecuritySettings after PATCH only system_name = (%+v, %v), want zero", sec, secErr)
	}
	_, appErr = identitySvc.Register(ctx, identity.RegisterInput{
		Email: "second@example.com", Password: "correct horse battery staple", DisplayName: "Second",
	})
	if appErr == nil || appErr.Code != core.CodeFeatureDisabled {
		t.Fatalf("second registration after init row = %v, want FEATURE_DISABLED", appErr)
	}

	// 显式开启开关后同一 identity 服务立即允许注册（证明注入的是 settings.Service）。
	if _, appErr := settingsSvc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 2,
		Patch:           settings.Patch{RegistrationEnabled: settingsTestBoolPtr(true)},
		ActorType:       "user", ActorID: "u1", RequestID: "req-2", RouteID: "api.settings.update",
	}); appErr != nil {
		t.Fatalf("enable registration: %v", appErr)
	}
	second, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "second@example.com", Password: "correct horse battery staple", DisplayName: "Second",
	})
	if appErr != nil || second.FirstUser {
		t.Fatalf("second registration enabled = (%+v, %v), want non-first success", second, appErr)
	}

	// 损坏文档（显式 null 模块值）必须与 settings service 一样 fail-closed。
	if _, err := st.Exec(ctx, `UPDATE system_settings SET document = ? WHERE id = 1`,
		`{"security":{"registration_enabled":true},"modules":{"helm":null}}`); err != nil {
		t.Fatalf("write corrupt settings: %v", err)
	}
	if _, appErr := settingsSvc.Get(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
		t.Fatalf("Get corrupt settings = %v, want INTERNAL_ERROR", appErr)
	}
	if _, appErr := settingsSvc.Public(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
		t.Fatalf("Public corrupt settings = %v, want INTERNAL_ERROR", appErr)
	}
	if _, err := settingsSvc.SecuritySettings(ctx); err == nil {
		t.Fatal("SecuritySettings corrupt settings returned nil error")
	}
	if enabled, err := settingsSvc.Enabled(ctx, "modules.helm"); enabled || err == nil {
		t.Fatalf("ModuleGate corrupt settings = (%v, %v), want fail-closed", enabled, err)
	}
	_, appErr = identitySvc.Register(ctx, identity.RegisterInput{
		Email: "third@example.com", Password: "correct horse battery staple", DisplayName: "Third",
	})
	if appErr == nil || appErr.Code != core.CodeServiceUnavailable {
		t.Fatalf("identity registration with corrupt settings = %v, want SERVICE_UNAVAILABLE", appErr)
	}

	// 数据库不可读时同样 fail-closed（identity 503 / settings 500）。
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	_, appErr = identitySvc.Register(ctx, identity.RegisterInput{
		Email: "fourth@example.com", Password: "correct horse battery staple", DisplayName: "Fourth",
	})
	if appErr == nil || appErr.Code != core.CodeServiceUnavailable {
		t.Fatalf("identity registration with closed store = %v, want SERVICE_UNAVAILABLE", appErr)
	}
	if _, appErr := settingsSvc.Public(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
		t.Fatalf("Public with closed store = %v, want INTERNAL_ERROR", appErr)
	}
}
