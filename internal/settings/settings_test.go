package settings_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

const (
	testActorID   = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"
	testRequestID = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11"
	testRouteID   = "api.settings.update"
)

func fixedTime() time.Time {
	return time.Date(2026, 12, 27, 8, 30, 15, 123_000_000, time.UTC)
}

func forEachDialect(t *testing.T, fn func(t *testing.T, st *store.Store)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		st := testdb.SQLite(t).Open(t)
		fn(t, st)
	})
	t.Run("postgres", func(t *testing.T) {
		st := testdb.Postgres(t).Open(t)
		fn(t, st)
	})
}

func newService(t *testing.T, st store.DB, opts ...settings.Option) *settings.Service {
	t.Helper()
	opts = append([]settings.Option{settings.WithClock(fixedTime)}, opts...)
	svc, err := settings.NewService(st, opts...)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func countSettingsRows(t *testing.T, st store.DB) int {
	t.Helper()
	var n int
	if err := st.QueryRow(context.Background(), `SELECT count(*) FROM system_settings WHERE id = 1`).Scan(&n); err != nil {
		t.Fatalf("count system_settings: %v", err)
	}
	return n
}

func requireCode(t *testing.T, appErr *core.Error, code core.Code) {
	t.Helper()
	if appErr == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	if appErr.Code != code {
		t.Fatalf("error code = %s, want %s (message=%q data=%v)", appErr.Code, code, appErr.Message, appErr.Data)
	}
}

func conflictCurrentVersion(t *testing.T, appErr *core.Error) int64 {
	t.Helper()
	requireCode(t, appErr, core.CodeVersionConflict)
	raw, err := json.Marshal(appErr.Data)
	if err != nil {
		t.Fatalf("marshal conflict data: %v", err)
	}
	var data struct {
		CurrentVersion *int64 `json:"current_version"`
	}
	if err := json.Unmarshal(raw, &data); err != nil || data.CurrentVersion == nil {
		t.Fatalf("conflict data = %s (err=%v)", raw, err)
	}
	return *data.CurrentVersion
}

func stringPtr(v string) *string { return &v }
func boolPtr(v bool) *bool       { return &v }
func intPtr(v int) *int          { return &v }

type recordingAudit struct {
	mu     sync.Mutex
	events []settings.AuditEvent
	txs    int
	err    error
}

func (a *recordingAudit) RecordSettingsUpdate(_ context.Context, tx store.Tx, event settings.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if tx != nil {
		a.txs++
	}
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, event)
	return nil
}

func (a *recordingAudit) snapshot() []settings.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]settings.AuditEvent(nil), a.events...)
}

func TestServiceDefaultDocumentAndPublicWhitelistBothDialects(t *testing.T) {
	forEachDialect(t, func(t *testing.T, st *store.Store) {
		svc := newService(t, st)
		ctx := context.Background()

		view, appErr := svc.Get(ctx)
		if appErr != nil {
			t.Fatalf("Get default: %v", appErr)
		}
		if view.Version != 1 || view.SystemName != "Containix" || view.LogoURL != "" || view.LogoPath != "" ||
			view.DefaultLocale != "en" || view.RegistrationEnabled ||
			view.Theme != (settings.Theme{PrimaryLight: "", PrimaryDark: "", Radius: 6}) ||
			view.Security != (settings.Security{RegistrationEnabled: false, SingleSession: false, OTPEnabled: false}) ||
			view.Agent != (settings.Agent{}) ||
			view.Modules != settings.DefaultModules() ||
			view.UpdatedBy != nil || view.UpdatedAt != nil {
			t.Fatalf("default view = %+v", view)
		}
		if view.Login != (settings.Login{}) {
			t.Fatalf("default login = %+v", view.Login)
		}
		if countSettingsRows(t, st) != 0 {
			t.Fatal("GET must not persist or initialize system_settings row")
		}

		// 公开白名单在缺失行（默认文档模式）同样只输出固定 6 字段。
		pub, pubErr := svc.Public(ctx)
		if pubErr != nil {
			t.Fatalf("Public default: %v", pubErr)
		}
		assertPublicWhitelist(t, pub, "Containix", "", "en", false)
		if countSettingsRows(t, st) != 0 {
			t.Fatal("Public must not persist system_settings row")
		}
		sec, secErr := svc.SecuritySettings(ctx)
		if secErr != nil || sec != (identity.SecuritySettings{}) {
			t.Fatalf("default SecuritySettings = (%+v, %v), want zero", sec, secErr)
		}
	})
}

func assertPublicWhitelist(t *testing.T, pub settings.Public, wantName, wantLogoURL, wantLocale string, wantRegistration bool) {
	t.Helper()
	if pub.SystemName != wantName || pub.LogoURL != wantLogoURL || pub.DefaultLocale != wantLocale || pub.RegistrationEnabled != wantRegistration {
		t.Fatalf("public fields = %+v", pub)
	}
	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatalf("marshal public: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("decode public json: %v", err)
	}
	wantKeys := map[string]bool{
		"system_name": true, "logo_url": true, "default_locale": true,
		"registration_enabled": true, "theme": true, "login": true,
	}
	if len(obj) != len(wantKeys) {
		t.Fatalf("public keys = %v, want exactly %v", obj, wantKeys)
	}
	for key := range wantKeys {
		if _, ok := obj[key]; !ok {
			t.Fatalf("public missing key %q: %s", key, raw)
		}
	}
	text := string(raw)
	for _, forbidden := range []string{
		`"modules"`, `"security"`, `"agent"`, `"updated_by"`, `"logo_path"`,
		`"background_path"`, `"docker_standalone"`, `"otp_enabled"`, `"single_session"`,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("public leaked forbidden content %s: %s", forbidden, text)
		}
	}
	var login map[string]json.RawMessage
	if err := json.Unmarshal(obj["login"], &login); err != nil {
		t.Fatalf("decode public login: %v", err)
	}
	if len(login) != 3 {
		t.Fatalf("public login keys = %v, want title/subtitle/footer", login)
	}
	for _, key := range []string{"title", "subtitle", "footer"} {
		if _, ok := login[key]; !ok {
			t.Fatalf("public login missing %q: %s", key, obj["login"])
		}
	}
}

func TestServiceUpdateRoundTripConflictAndAuditBothDialects(t *testing.T) {
	forEachDialect(t, func(t *testing.T, st *store.Store) {
		audit := &recordingAudit{}
		svc := newService(t, st, settings.WithAuditRecorder(audit))
		ctx := context.Background()

		patch := settings.Patch{
			SystemName:          stringPtr("  Acme Platform  "),
			DefaultLocale:       stringPtr("zh-cn"),
			RegistrationEnabled: boolPtr(true),
			Theme: &settings.ThemePatch{
				PrimaryLight: stringPtr("#AABBCC"),
				PrimaryDark:  stringPtr("#112233"),
				Radius:       intPtr(12),
			},
			Login: &settings.LoginPatch{
				Title:    stringPtr("Sign in to Acme"),
				Subtitle: stringPtr("Line one\nLine two"),
				Footer:   stringPtr("Acme Footer"),
			},
			Security: &settings.SecurityPatch{
				SingleSession: boolPtr(true),
				OTPEnabled:    boolPtr(true),
			},
			Agent: &settings.AgentPatch{},
			Modules: map[string]bool{
				settings.ModuleDockerStandalone: true,
				settings.ModuleNotifications:    true,
			},
		}
		view, appErr := svc.Update(ctx, settings.UpdateInput{
			ExpectedVersion: 1,
			Patch:           patch,
			ActorType:       "user",
			ActorID:         testActorID,
			RequestID:       testRequestID,
			RouteID:         testRouteID,
		})
		if appErr != nil {
			t.Fatalf("Update: %v", appErr)
		}
		if view.Version != 2 || view.SystemName != "Acme Platform" || view.DefaultLocale != "zh-CN" ||
			!view.RegistrationEnabled || !view.Security.RegistrationEnabled ||
			!view.Security.SingleSession || !view.Security.OTPEnabled ||
			view.Theme != (settings.Theme{PrimaryLight: "#aabbcc", PrimaryDark: "#112233", Radius: 12}) ||
			view.Login.Title != "Sign in to Acme" || view.Login.Subtitle != "Line one\nLine two" || view.Login.Footer != "Acme Footer" ||
			!view.Modules.DockerStandalone || !view.Modules.Notifications || view.Modules.Helm {
			t.Fatalf("updated view = %+v", view)
		}
		if view.UpdatedBy == nil || *view.UpdatedBy != testActorID {
			t.Fatalf("updated_by = %v", view.UpdatedBy)
		}
		if view.UpdatedAt == nil || *view.UpdatedAt != core.MillisFromTime(fixedTime()) {
			t.Fatalf("updated_at = %v", view.UpdatedAt)
		}

		// 审计事件：成功、同事务 tx、actor/request/route/outcome/resource/reason/changes 完整且不含字段值。
		events := audit.snapshot()
		if len(events) != 1 || audit.txs != 1 {
			t.Fatalf("audit events=%+v txs=%d", events, audit.txs)
		}
		ev := events[0]
		if ev.Action != "settings.update" || ev.Outcome != "success" || ev.ActorType != "user" ||
			ev.ActorID != testActorID || ev.RequestID != testRequestID || ev.RouteID != testRouteID ||
			ev.ResourceType != "system_settings" || ev.ResourceID != "1" || ev.Reason == "" || ev.Version != 2 {
			t.Fatalf("audit event = %+v", ev)
		}
		evJSON, _ := json.Marshal(ev)
		for _, wantChange := range []string{
			"system_name", "default_locale", "registration_enabled", "security.registration_enabled",
			"theme.primary_light", "theme.primary_dark", "theme.radius",
			"login.title", "login.subtitle", "login.footer",
			"security.single_session", "security.otp_enabled",
			"modules.docker_standalone", "modules.notifications",
		} {
			found := false
			for _, c := range ev.Changes {
				if c == wantChange {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("audit changes missing %q: %v", wantChange, ev.Changes)
			}
		}
		if strings.Contains(string(evJSON), "Acme Platform") || strings.Contains(string(evJSON), "Sign in to Acme") {
			t.Fatalf("audit leaked setting values: %s", evJSON)
		}

		// GET 往返读取持久化文档与元数据。
		got, getErr := svc.Get(ctx)
		if getErr != nil {
			t.Fatalf("Get after update: %v", getErr)
		}
		if got.Version != 2 || got.SystemName != "Acme Platform" || got.DefaultLocale != "zh-CN" ||
			!got.RegistrationEnabled || got.Security != view.Security || got.Theme != view.Theme ||
			got.Login != view.Login || got.Modules != view.Modules ||
			got.UpdatedBy == nil || *got.UpdatedBy != testActorID ||
			got.UpdatedAt == nil || *got.UpdatedAt != *view.UpdatedAt {
			t.Fatalf("GET view = %+v", got)
		}
		// 持久化文档保留顶层与 security.registration_enabled 同步。
		var rawDoc string
		if err := st.QueryRow(ctx, `SELECT document FROM system_settings WHERE id = 1`).Scan(&rawDoc); err != nil {
			t.Fatalf("read document: %v", err)
		}
		var storedDoc map[string]any
		if err := json.Unmarshal([]byte(rawDoc), &storedDoc); err != nil {
			t.Fatalf("decode stored document: %v", err)
		}
		if storedDoc["registration_enabled"] != true {
			t.Fatalf("stored registration_enabled = %v", storedDoc["registration_enabled"])
		}
		sec := storedDoc["security"].(map[string]any)
		if sec["registration_enabled"] != true || sec["single_session"] != true || sec["otp_enabled"] != true {
			t.Fatalf("stored security = %v", sec)
		}
		mods := storedDoc["modules"].(map[string]any)
		if len(mods) != 8 || mods["docker_standalone"] != true || mods["notifications"] != true || mods["helm"] != false {
			t.Fatalf("stored modules = %v", mods)
		}
		if _, ok := storedDoc["agent"]; !ok {
			t.Fatalf("stored document missing reserved agent field: %v", storedDoc)
		}

		// Public 投影：固定 6 字段，不泄露更新后的内部值/路径/开关。
		pub, pubErr := svc.Public(ctx)
		if pubErr != nil {
			t.Fatalf("Public after update: %v", pubErr)
		}
		assertPublicWhitelist(t, pub, "Acme Platform", "", "zh-CN", true)
		if pub.Theme != view.Theme || pub.Login.Title != "Sign in to Acme" ||
			pub.Login.Subtitle != "Line one\nLine two" || pub.Login.Footer != "Acme Footer" {
			t.Fatalf("public projection = %+v", pub)
		}

		// 过期版本条件写：409 VERSION_CONFLICT + data.current_version，无部分写入/新审计。
		_, staleErr := svc.Update(ctx, settings.UpdateInput{
			ExpectedVersion: 1,
			Patch:           settings.Patch{SystemName: stringPtr("Stale")},
			ActorType:       "user", ActorID: testActorID, RequestID: testRequestID, RouteID: testRouteID,
		})
		if current := conflictCurrentVersion(t, staleErr); current != 2 {
			t.Fatalf("stale current_version = %d, want 2", current)
		}
		if len(audit.snapshot()) != 1 {
			t.Fatalf("stale conflict must not write success audit: %+v", audit.snapshot())
		}
		afterStale, _ := svc.Get(ctx)
		if afterStale.Version != 2 || afterStale.SystemName != "Acme Platform" {
			t.Fatalf("stale update mutated state: %+v", afterStale)
		}

		// 缺失 If-Match/ExpectedVersion=0 -> 428。
		_, preconditionErr := svc.Update(ctx, settings.UpdateInput{
			ExpectedVersion: 0,
			Patch:           settings.Patch{SystemName: stringPtr("No Precondition")},
		})
		requireCode(t, preconditionErr, core.CodePreconditionRequired)

	})
}

// TestServiceConcurrentUpdatesSingleWinnerBothDialects 验证同版本并发条件写恰一成功，
// 其余 409 VERSION_CONFLICT 且 current_version 为胜者版本。
func TestServiceConcurrentUpdatesSingleWinnerBothDialects(t *testing.T) {
	forEachDialect(t, func(t *testing.T, st *store.Store) {
		audit := &recordingAudit{}
		svc := newService(t, st, settings.WithAuditRecorder(audit))
		ctx := context.Background()
		// 初始化默认行到 version=1 之外，并发写从缺失行开始同样只允许一个以 version=1 条件初始化。
		const workers = 8
		start := make(chan struct{})
		type outcome struct {
			view settings.View
			err  *core.Error
		}
		results := make(chan outcome, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				view, appErr := svc.Update(ctx, settings.UpdateInput{
					ExpectedVersion: 1,
					Patch:           settings.Patch{SystemName: stringPtr(fmt.Sprintf("Winner-%d", i))},
					ActorType:       "user", ActorID: testActorID, RequestID: testRequestID, RouteID: testRouteID,
				})
				results <- outcome{view, appErr}
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)
		winners := 0
		conflicts := 0
		var winnerName string
		for res := range results {
			if res.err == nil {
				winners++
				winnerName = res.view.SystemName
				if res.view.Version != 2 {
					t.Fatalf("winner version = %d, want 2", res.view.Version)
				}
				continue
			}
			if res.err.Code != core.CodeVersionConflict {
				t.Fatalf("concurrent loser code = %s (%v), want VERSION_CONFLICT", res.err.Code, res.err)
			}
			if current := conflictCurrentVersion(t, res.err); current != 2 {
				t.Fatalf("concurrent loser current_version = %d, want 2", current)
			}
			conflicts++
		}
		if winners != 1 || conflicts != workers-1 {
			t.Fatalf("winners=%d conflicts=%d, want 1/%d", winners, conflicts, workers-1)
		}
		final, finalErr := svc.Get(ctx)
		if finalErr != nil {
			t.Fatalf("final Get: %v", finalErr)
		}
		if final.Version != 2 || final.SystemName != winnerName {
			t.Fatalf("final = %+v, winner=%q", final, winnerName)
		}
		if len(audit.snapshot()) != 1 {
			t.Fatalf("success audit count = %d, want 1", len(audit.snapshot()))
		}
	})
}

func TestServiceModuleGateFailClosedBothDialects(t *testing.T) {
	forEachDialect(t, func(t *testing.T, st *store.Store) {
		svc := newService(t, st)
		ctx := context.Background()
		var _ httpx.ModuleGate = svc

		// 缺失行：fail-closed，明确返回 ErrSettingsMissing 与 false。
		enabled, err := svc.Enabled(ctx, "modules.notifications")
		if enabled || !errors.Is(err, settings.ErrSettingsMissing) {
			t.Fatalf("missing row gate = (%v, %v), want (false, ErrSettingsMissing)", enabled, err)
		}
		if _, err := svc.Enabled(ctx, "modules.unknown"); err == nil {
			t.Fatal("unknown module key must fail closed")
		}

		// 默认文档写入后所有模块仍关闭；仅显式开启的模块返回 true。
		if _, appErr := svc.Update(ctx, settings.UpdateInput{
			ExpectedVersion: 1,
			Patch:           settings.Patch{Modules: map[string]bool{settings.ModuleHelm: true, settings.ModuleNodeFilesWrite: false}},
			ActorType:       "user", ActorID: testActorID, RequestID: testRequestID, RouteID: testRouteID,
		}); appErr != nil {
			t.Fatalf("enable module: %v", appErr)
		}
		for _, module := range settings.KnownModuleKeys() {
			enabled, err := svc.Enabled(ctx, module)
			if err != nil {
				t.Fatalf("Enabled(%s): %v", module, err)
			}
			want := module == "modules.helm"
			if enabled != want {
				t.Fatalf("Enabled(%s) = %v, want %v", module, enabled, want)
			}
		}

		// 文档损坏/未知模块键/读取失败：返回 false + error（fail-closed）。
		if _, err := st.Exec(ctx, `UPDATE system_settings SET document = ? WHERE id = 1`, `{"modules":{"helm":true,"bogus":true}}`); err != nil {
			t.Fatalf("corrupt document: %v", err)
		}
		enabled, err = svc.Enabled(ctx, "modules.helm")
		if enabled || err == nil {
			t.Fatalf("corrupt document gate = (%v, %v), want fail-closed", enabled, err)
		}
		if _, appErr := svc.Get(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
			t.Fatalf("corrupt document Get = %v, want 500 INTERNAL_ERROR", appErr)
		}
		if _, appErr := svc.Public(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
			t.Fatalf("corrupt document Public = %v, want 500 INTERNAL_ERROR", appErr)
		}

		// 底层读取失败（关闭 Store）同样 fail-closed。
		closed := testdb.SQLite(t).Open(t)
		closedSvc := newService(t, closed)
		if err := closed.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		enabled, err = closedSvc.Enabled(ctx, "modules.notifications")
		if enabled || err == nil {
			t.Fatalf("closed DB gate = (%v, %v), want fail-closed", enabled, err)
		}
		if _, appErr := closedSvc.Public(ctx); appErr == nil {
			t.Fatal("closed DB Public must fail closed")
		}
	})
}

func TestServiceValidationBothDialectIndependent(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	svc := newService(t, st)
	ctx := context.Background()

	valid := func(body string) settings.Patch {
		patch, appErr := settings.ParsePatchJSON([]byte(body))
		if appErr != nil {
			t.Fatalf("ParsePatchJSON(%s): %v", body, appErr)
		}
		return patch
	}
	cases := []struct {
		name      string
		patch     settings.Patch
		wantCode  core.Code
		field     string
		fieldCode core.FieldErrorCode
	}{
		{
			name: "invalid_locale", patch: settings.Patch{DefaultLocale: stringPtr("fr")},
			wantCode: core.CodeValidationError, field: "default_locale", fieldCode: core.FieldUnsupportedValue,
		},
		{
			name: "theme_pair_missing_partner", patch: valid(`{"theme":{"primary_light":"#112233"}}`),
			wantCode: core.CodeValidationError, field: "theme.primary_dark", fieldCode: core.FieldRequired,
		},
		{
			name: "theme_radius_out_of_range", patch: settings.Patch{Theme: &settings.ThemePatch{Radius: intPtr(33)}},
			wantCode: core.CodeValidationError, field: "theme.radius", fieldCode: core.FieldOutOfRange,
		},
		{
			name: "theme_invalid_color", patch: settings.Patch{Theme: &settings.ThemePatch{
				PrimaryLight: stringPtr("#12345"), PrimaryDark: stringPtr("#112233"),
			}},
			wantCode: core.CodeValidationError, field: "theme.primary_light", fieldCode: core.FieldInvalidFormat,
		},
		{
			name: "unknown_module_in_typed_patch", patch: settings.Patch{Modules: map[string]bool{"bogus": true}},
			wantCode: core.CodeValidationError, field: "modules.bogus", fieldCode: core.FieldUnknownField,
		},
		{
			name: "registration_conflict", patch: settings.Patch{
				RegistrationEnabled: boolPtr(true),
				Security:            &settings.SecurityPatch{RegistrationEnabled: boolPtr(false)},
			},
			wantCode: core.CodeValidationError, field: "security.registration_enabled", fieldCode: core.FieldConflict,
		},
		{
			name: "empty_system_name", patch: settings.Patch{SystemName: stringPtr("   ")},
			wantCode: core.CodeValidationError, field: "system_name", fieldCode: core.FieldRequired,
		},
		{
			name: "system_name_too_long", patch: settings.Patch{SystemName: stringPtr(strings.Repeat("a", settings.MaxSystemNameRunes+1))},
			wantCode: core.CodeValidationError, field: "system_name", fieldCode: core.FieldTooLong,
		},
		{
			name: "login_title_too_long", patch: settings.Patch{Login: &settings.LoginPatch{Title: stringPtr(strings.Repeat("x", settings.MaxLoginTitleRunes+1))}},
			wantCode: core.CodeValidationError, field: "login.title", fieldCode: core.FieldTooLong,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, appErr := svc.Update(ctx, settings.UpdateInput{ExpectedVersion: 1, Patch: tc.patch})
			requireCode(t, appErr, tc.wantCode)
			found := false
			for _, f := range appErr.Fields {
				if f.Field == tc.field && f.Code == tc.fieldCode {
					found = true
				}
			}
			if !found {
				t.Fatalf("fields = %+v, want %s/%s", appErr.Fields, tc.field, tc.fieldCode)
			}
			if countSettingsRows(t, st) != 0 {
				t.Fatal("failed validation must roll back default row insertion")
			}
		})
		_ = i
	}
	// 合法更新带出派生 logo_url；公开投影不泄露 logo_path。
	if _, appErr := svc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           valid(`{"system_name":"Logo Test"}`),
		ActorType:       "user", ActorID: testActorID, RequestID: testRequestID, RouteID: testRouteID,
	}); appErr != nil {
		t.Fatalf("valid update: %v", appErr)
	}
	// 直接写库模拟上传端点设置的相对键（PATCH 不允许修改）。
	logoKey := "branding/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12.png"
	bgKey := "login-background/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13.jpg"
	docJSON, _ := json.Marshal(map[string]any{
		"system_name":          "Logo Test",
		"logo_path":            logoKey,
		"default_locale":       "en",
		"registration_enabled": false,
		"theme":                settings.Theme{Radius: 6},
		"login":                settings.Login{Title: "Hi", BackgroundPath: bgKey},
		"security":             settings.Security{RegistrationEnabled: false},
		"agent":                settings.Agent{},
		"modules":              settings.DefaultModules(),
	})
	if _, err := st.Exec(ctx, `UPDATE system_settings SET document = ?, version = version + 1 WHERE id = 1`, string(docJSON)); err != nil {
		t.Fatalf("seed logo/bg paths: %v", err)
	}
	view, appErr := svc.Get(ctx)
	if appErr != nil {
		t.Fatalf("Get logo: %v", appErr)
	}
	if view.LogoPath != logoKey || view.LogoURL != "/files/branding/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12.png" {
		t.Fatalf("logo projection = path %q url %q", view.LogoPath, view.LogoURL)
	}
	pub, pubErr := svc.Public(ctx)
	if pubErr != nil {
		t.Fatalf("Public logo: %v", pubErr)
	}
	assertPublicWhitelist(t, pub, "Logo Test", view.LogoURL, "en", false)
	if pub.Login.Title != "Hi" {
		t.Fatalf("public login = %+v", pub.Login)
	}
}

func TestParsePatchJSONErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		code  core.Code
		field string
		fcode core.FieldErrorCode
	}{
		{name: "unknown_field", body: `{"bogus":true}`, code: core.CodeValidationError, field: "bogus", fcode: core.FieldUnknownField},
		{name: "readonly_logo_path", body: `{"logo_path":"branding/a.png"}`, code: core.CodeValidationError, field: "logo_path", fcode: core.FieldNotAllowed},
		{name: "readonly_login_background", body: `{"login":{"background_path":"login-background/a.png"}}`, code: core.CodeValidationError, field: "login.background_path", fcode: core.FieldNotAllowed},
		{name: "unknown_module_key", body: `{"modules":{"bogus":true}}`, code: core.CodeValidationError, field: "modules.bogus", fcode: core.FieldUnknownField},
		{name: "module_wrong_type", body: `{"modules":{"helm":"true"}}`, code: core.CodeValidationError, field: "modules.helm", fcode: core.FieldInvalidType},
		{name: "null_theme", body: `{"theme":null}`, code: core.CodeValidationError, field: "theme", fcode: core.FieldInvalidType},
		{name: "theme_wrong_type", body: `{"theme":{"primary_light":123}}`, code: core.CodeValidationError, field: "theme.primary_light", fcode: core.FieldInvalidType},
		{name: "theme_unknown_field", body: `{"theme":{"bogus":1}}`, code: core.CodeValidationError, field: "theme.bogus", fcode: core.FieldUnknownField},
		{name: "agent_unknown_field", body: `{"agent":{"foo":true}}`, code: core.CodeValidationError, field: "agent.foo", fcode: core.FieldUnknownField},
		{name: "login_too_long", body: `{"login":{"title":"` + strings.Repeat("x", settings.MaxLoginTitleRunes+1) + `"}}`, code: core.CodeValidationError, field: "login.title", fcode: core.FieldTooLong},
		{name: "registration_null", body: `{"registration_enabled":null}`, code: core.CodeValidationError, field: "registration_enabled", fcode: core.FieldInvalidType},
		{name: "malformed_json", body: `{"system_name":`, code: core.CodeInvalidRequest},
		{name: "trailing_json", body: `{"system_name":"A"} {}`, code: core.CodeInvalidRequest},
		{name: "top_level_array", body: `[]`, code: core.CodeInvalidRequest},
		{name: "top_level_null", body: `null`, code: core.CodeInvalidRequest},
		{name: "duplicate_key", body: `{"system_name":"A","system_name":"B"}`, code: core.CodeInvalidRequest},
		{name: "duplicate_nested_key", body: `{"theme":{"radius":1,"radius":2}}`, code: core.CodeInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, appErr := settings.ParsePatchJSON([]byte(tc.body))
			requireCode(t, appErr, tc.code)
			if tc.field == "" {
				return
			}
			found := false
			for _, f := range appErr.Fields {
				if f.Field == tc.field && f.Code == tc.fcode {
					found = true
				}
			}
			if !found {
				t.Fatalf("fields = %+v, want %s/%s", appErr.Fields, tc.field, tc.fcode)
			}
		})
	}
	// 多字段错误应聚合、排序并保留全部可判定项。
	_, appErr := settings.ParsePatchJSON([]byte(`{"zeta":1,"alpha":2,"modules":{"unknown":true},"theme":{"radius":40}}`))
	requireCode(t, appErr, core.CodeValidationError)
	fields := appErr.Fields
	if len(fields) < 4 {
		t.Fatalf("expected aggregated field errors, got %+v", fields)
	}
	if fields[0].Field != "alpha" || fields[len(fields)-1].Field != "zeta" {
		t.Fatalf("fields not sorted: %+v", fields)
	}
}

func TestServiceAuditFailureRollsBackUpdate(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	auditErr := errors.New("audit unavailable (secret internal detail)")
	svc := newService(t, st, settings.WithAuditRecorder(&recordingAudit{err: auditErr}))
	ctx := context.Background()
	_, appErr := svc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{SystemName: stringPtr("Never")},
		ActorType:       "user", ActorID: testActorID, RequestID: testRequestID, RouteID: testRouteID,
	})
	requireCode(t, appErr, core.CodeInternalError)
	if strings.Contains(appErr.Error(), "secret internal detail") || strings.Contains(appErr.Message, "audit unavailable") {
		t.Fatalf("internal audit error leaked: %v", appErr)
	}
	if countSettingsRows(t, st) != 0 {
		t.Fatal("audit failure must roll back inserted/updated row")
	}
	got, getErr := svc.Get(ctx)
	if getErr != nil || got.Version != 1 || got.SystemName != "Containix" {
		t.Fatalf("state after audit failure = %+v err=%v", got, getErr)
	}
}

func TestParseIfMatchVersion(t *testing.T) {
	cases := []struct {
		name        string
		values      []string
		wantVersion int64
		wantPresent bool
		wantErr     bool
	}{
		{name: "missing", values: nil, wantPresent: false},
		{name: "valid_one", values: []string{`"1"`}, wantVersion: 1, wantPresent: true},
		{name: "valid_large", values: []string{`"4294967296"`}, wantVersion: 4294967296, wantPresent: true},
		{name: "weak", values: []string{`W/"1"`}, wantPresent: true, wantErr: true},
		{name: "star", values: []string{`*`}, wantPresent: true, wantErr: true},
		{name: "list", values: []string{`"1", "2"`}, wantPresent: true, wantErr: true},
		{name: "multiple_headers", values: []string{`"1"`, `"2"`}, wantPresent: true, wantErr: true},
		{name: "unquoted", values: []string{`1`}, wantPresent: true, wantErr: true},
		{name: "zero", values: []string{`"0"`}, wantPresent: true, wantErr: true},
		{name: "leading_zero", values: []string{`"01"`}, wantPresent: true, wantErr: true},
		{name: "non_numeric", values: []string{`"v1"`}, wantPresent: true, wantErr: true},
		{name: "empty", values: []string{``}, wantPresent: true, wantErr: true},
		{name: "overflow", values: []string{`"999999999999999999999999"`}, wantPresent: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			version, present, err := settings.ParseIfMatchVersion(tc.values)
			if present != tc.wantPresent || version != tc.wantVersion || (err != nil) != tc.wantErr {
				t.Fatalf("ParseIfMatchVersion(%v) = (%d,%v,%v), want (%d,%v,err=%v)",
					tc.values, version, present, err, tc.wantVersion, tc.wantPresent, tc.wantErr)
			}
			if (err != nil) != tc.wantErr || (tc.wantErr && !errors.Is(err, settings.ErrInvalidIfMatch)) {
				t.Fatalf("unexpected err: %v", err)
			}
		})
	}
	if got := settings.FormatETag(7); got != `"7"` {
		t.Fatalf("FormatETag = %q", got)
	}
}

func TestLogoURLFromPathAndModuleKeys(t *testing.T) {
	if got := settings.LogoURLFromPath("branding/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png"); got != "/files/branding/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png" {
		t.Fatalf("LogoURLFromPath valid = %q", got)
	}
	for _, bad := range []string{
		"", "avatars/x.png", "branding/../evil.png", "branding/a..png", "branding/a/b.png",
		"/files/branding/a.png", "branding/a.exe", "branding/a.png%2f", "login-background/a.png",
	} {
		if got := settings.LogoURLFromPath(bad); got != "" {
			t.Fatalf("LogoURLFromPath(%q) = %q, want empty", bad, got)
		}
	}
	keys := settings.KnownModuleKeys()
	want := []string{
		"modules.docker_standalone", "modules.docker_swarm", "modules.helm", "modules.image_scan",
		"modules.kubernetes", "modules.node_files", "modules.node_files_write", "modules.notifications",
	}
	if fmt.Sprint(keys) != fmt.Sprint(want) {
		t.Fatalf("KnownModuleKeys = %v, want %v", keys, want)
	}
	if !settings.IsKnownModuleKey("modules.helm") || settings.IsKnownModuleKey("modules.bogus") || settings.IsKnownModuleKey("helm") {
		t.Fatal("IsKnownModuleKey mismatch")
	}
	if utf8.RuneCountInString(settings.DefaultSystemName) == 0 {
		t.Fatal("default system name empty")
	}
}

func TestDecodeStoredDocumentLegacyDefaultsAndNormalization(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	ctx := context.Background()
	// 仅提供旧字段：缺失字段沿用默认值，registration 仅顶层出现时同步 security。
	doc := `{"system_name":"Legacy","registration_enabled":false,"theme":{"primary_light":"#ABCDEF","primary_dark":"#123456"},"modules":{"helm":true}}`
	now := int64(1700000000000)
	if _, err := st.Exec(ctx, `INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at) VALUES (1, 3, ?, ?, ?, ?)`, doc, "u1", now, now); err != nil {
		t.Fatalf("insert legacy doc: %v", err)
	}
	svc := newService(t, st)
	view, appErr := svc.Get(ctx)
	if appErr != nil {
		t.Fatalf("Get legacy: %v", appErr)
	}
	if view.Version != 3 || view.SystemName != "Legacy" || view.DefaultLocale != "en" ||
		view.RegistrationEnabled || view.Security.RegistrationEnabled ||
		view.Theme.PrimaryLight != "#abcdef" || view.Theme.PrimaryDark != "#123456" || view.Theme.Radius != 6 ||
		!view.Modules.Helm || view.Modules.Notifications ||
		view.UpdatedBy == nil || *view.UpdatedBy != "u1" ||
		view.UpdatedAt == nil || *view.UpdatedAt != core.Millis(now) {
		t.Fatalf("legacy view = %+v", view)
	}
	if enabled, err := svc.Enabled(ctx, "modules.helm"); err != nil || !enabled {
		t.Fatalf("legacy gate helm = (%v,%v)", enabled, err)
	}
	if enabled, err := svc.Enabled(ctx, "modules.notifications"); err != nil || enabled {
		t.Fatalf("legacy gate notifications = (%v,%v)", enabled, err)
	}
	// 顶层与 security.registration_enabled 同时出现但矛盾按损坏文档 fail-closed。
	if _, err := st.Exec(ctx, `UPDATE system_settings SET document = ? WHERE id = 1`, `{"registration_enabled":true,"security":{"registration_enabled":false}}`); err != nil {
		t.Fatalf("write mismatched doc: %v", err)
	}
	if _, appErr := svc.Get(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
		t.Fatalf("mismatched registration doc = %v, want internal error", appErr)
	}
}

func TestDecodeStoredDocumentRejectsExplicitNullAndInvalidTypes(t *testing.T) {
	var mods settings.Modules
	if err := json.Unmarshal([]byte(`{"helm":null}`), &mods); err == nil {
		t.Fatal("Modules.UnmarshalJSON accepted explicit null")
	}
	if err := json.Unmarshal([]byte(`null`), &mods); err == nil {
		t.Fatal("Modules.UnmarshalJSON accepted null object")
	}
	if err := json.Unmarshal([]byte(`{"bogus":true}`), &mods); err == nil {
		t.Fatal("Modules.UnmarshalJSON accepted unknown key")
	}

	forEachDialect(t, func(t *testing.T, st *store.Store) {
		svc := newService(t, st)
		ctx := context.Background()
		badDocs := []string{
			`{"system_name":null}`,
			`{"default_locale":null}`,
			`{"registration_enabled":null}`,
			`{"logo_path":null}`,
			`{"theme":{"primary_light":null}}`,
			`{"theme":{"primary_dark":null}}`,
			`{"theme":{"radius":null}}`,
			`{"theme":null}`,
			`{"login":{"title":null}}`,
			`{"login":{"background_path":null}}`,
			`{"login":null}`,
			`{"security":{"registration_enabled":null}}`,
			`{"security":{"single_session":null}}`,
			`{"security":{"otp_enabled":null}}`,
			`{"security":null}`,
			`{"modules":{"helm":null}}`,
			`{"modules":null}`,
			`{"agent":null}`,
			`{"system_name":123}`,
			`{"theme":{"radius":"6"}}`,
			`{"security":{"otp_enabled":1}}`,
			`{"modules":{"helm":"true"}}`,
			`{"modules":[true]}`,
			`{"modules":{"bogus":true}}`,
			`{"agent":{"bogus":true}}`,
			`{"unknown":1}`,
			`{"system_name":null,"default_locale":null,"registration_enabled":null,"theme":{"primary_light":null,"primary_dark":null,"radius":null},"login":{"title":null},"security":{"registration_enabled":null,"single_session":null,"otp_enabled":null},"modules":{"helm":null}}`,
		}
		const upsert = `INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at)
			VALUES (1, 1, ?, 'test', 1, 1)
			ON CONFLICT (id) DO UPDATE SET version = 1, document = excluded.document`
		for i, doc := range badDocs {
			if _, err := st.Exec(ctx, upsert, doc); err != nil {
				t.Fatalf("case %d seed corrupt doc: %v", i, err)
			}
			if _, appErr := svc.Get(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
				t.Fatalf("case %d GET corrupt doc = %v, want INTERNAL_ERROR", i, appErr)
			}
			if _, appErr := svc.Public(ctx); appErr == nil || appErr.Code != core.CodeInternalError {
				t.Fatalf("case %d Public corrupt doc = %v, want INTERNAL_ERROR", i, appErr)
			}
			if _, appErr := svc.Update(ctx, settings.UpdateInput{
				ExpectedVersion: 1,
				Patch:           settings.Patch{SystemName: stringPtr("Should Not Apply")},
			}); appErr == nil || appErr.Code != core.CodeInternalError {
				t.Fatalf("case %d Update corrupt doc = %v, want INTERNAL_ERROR", i, appErr)
			}
			if enabled, err := svc.Enabled(ctx, "modules.helm"); enabled || err == nil {
				t.Fatalf("case %d ModuleGate corrupt doc = (%v, %v), want fail-closed", i, enabled, err)
			}
			if _, err := svc.SecuritySettings(ctx); err == nil {
				t.Fatalf("case %d SecuritySettings corrupt doc = nil error", i)
			}
			var stored string
			if err := st.QueryRow(ctx, `SELECT document FROM system_settings WHERE id = 1`).Scan(&stored); err != nil {
				t.Fatalf("case %d read stored doc: %v", i, err)
			}
			if stored != doc {
				t.Fatalf("case %d corrupt doc overwritten: got %q want %q", i, stored, doc)
			}
		}
		// 字段缺失的旧文档仍兼容：缺失字段沿用 ADR 0016 fail-closed 默认值。
		if _, err := st.Exec(ctx, upsert, `{"system_name":"Partial"}`); err != nil {
			t.Fatalf("seed partial doc: %v", err)
		}
		view, appErr := svc.Get(ctx)
		if appErr != nil {
			t.Fatalf("Get partial doc: %v", appErr)
		}
		if view.SystemName != "Partial" || view.DefaultLocale != "en" || view.RegistrationEnabled ||
			view.Security != (settings.Security{}) || view.Theme.Radius != settings.DefaultThemeRadius ||
			view.Modules != settings.DefaultModules() {
			t.Fatalf("partial view = %+v", view)
		}
		if sec, err := svc.SecuritySettings(ctx); err != nil || sec != (identity.SecuritySettings{}) {
			t.Fatalf("partial SecuritySettings = (%+v, %v), want zero", sec, err)
		}
	})
}

func TestUpdateWithExplicitConditionalWriteRaceConflict(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	svc := newService(t, st)
	ctx := context.Background()
	if _, appErr := svc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{SystemName: stringPtr("A")},
	}); appErr != nil {
		t.Fatalf("init update: %v", appErr)
	}
	// 直接写库推进 version，模拟另一副本已提交；旧版本条件写返回 409 且 current_version 准确。
	res, err := st.Exec(ctx, `UPDATE system_settings SET version = version + 1 WHERE id = 1`)
	if err != nil {
		t.Fatalf("bump version: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("bump affected = %d", n)
	}
	_, conflict := svc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 2,
		Patch:           settings.Patch{SystemName: stringPtr("B")},
	})
	if current := conflictCurrentVersion(t, conflict); current != 3 {
		t.Fatalf("current_version = %d, want 3", current)
	}
	got, _ := svc.Get(ctx)
	if got.Version != 3 || got.SystemName != "A" {
		t.Fatalf("state after race = %+v", got)
	}
}
