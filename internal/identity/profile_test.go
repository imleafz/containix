package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type profileEnv struct {
	*testEnv
	avatar     *storage.Store
	avatarRoot string
}

func eachProfileDialect(t *testing.T, fn func(t *testing.T, env *profileEnv)) {
	t.Helper()
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		root := t.TempDir()
		av, err := storage.New(root)
		if err != nil {
			t.Fatalf("storage.New: %v", err)
		}
		t.Cleanup(func() { _ = av.Close() })
		env := newTestEnv(t, st, identity.WithAvatarStore(av))
		fn(t, &profileEnv{testEnv: env, avatar: av, avatarRoot: root})
	})
}

func (e *profileEnv) serviceWith(opts ...identity.Option) *identity.Service {
	e.t.Helper()
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		e.t.Fatalf("crypto.NewDefaultSuite: %v", err)
	}
	base := []identity.Option{
		identity.WithPasswordHasher(e.fh),
		identity.WithAuditSink(e.audit),
		identity.WithAvatarStore(e.avatar),
	}
	svc, err := identity.New(e.st, suite, append(base, opts...)...)
	if err != nil {
		e.t.Fatalf("identity.New: %v", err)
	}
	return svc
}

func derefString(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func TestProfileUpdateFlowConflictConcurrencyAndPrecondition(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		first := env.mustRegister("admin@example.com", testPassword, "Admin")
		env.writeSettings(`{"security":{"registration_enabled":true}}`)
		second := env.mustRegister("second@example.com", testPassword, "Second")
		env.audit.reset()

		// 更新 email/display_name：email 归一化小写、display_name 去首尾空白。
		email := "  New.Admin@Example.COM "
		display := "  New Name  "
		updated, appErr := env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{
			Email: &email, DisplayName: &display,
		})
		if appErr != nil {
			t.Fatalf("UpdateProfile: %v", appErr)
		}
		if updated.Email != "new.admin@example.com" || updated.DisplayName != "New Name" ||
			updated.UpdatedAt < first.User.UpdatedAt || updated.ETag() == "" {
			t.Fatalf("updated user = %+v", updated)
		}
		if updated.AvatarKey != nil || updated.AvatarURL != nil {
			t.Fatalf("new user unexpectedly has avatar: key=%v url=%v", derefString(updated.AvatarKey), derefString(updated.AvatarURL))
		}
		storedEmail := env.queryString("SELECT email FROM users WHERE id = ?", first.User.ID)
		storedDisplay := env.queryString("SELECT display_name FROM users WHERE id = ?", first.User.ID)
		if storedEmail != "new.admin@example.com" || storedDisplay != "New Name" {
			t.Fatalf("stored profile = %q / %q", storedEmail, storedDisplay)
		}
		events := env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionProfileUpdate || events[0].Outcome != "success" ||
			events[0].ActorID != first.User.ID || events[0].ResourceID != first.User.ID {
			t.Fatalf("profile update audit = %+v", events)
		}
		changed, ok := events[0].Details["changed_fields"].([]string)
		if !ok || strings.Join(changed, ",") != "display_name,email" {
			t.Fatalf("changed_fields = %#v", events[0].Details["changed_fields"])
		}
		rawAudit, _ := json.Marshal(events)
		for _, secret := range []string{"new.admin@example.com", "New Name", "Admin", "Second", testPassword} {
			if strings.Contains(string(rawAudit), secret) {
				t.Fatalf("audit leaked value %q: %s", secret, rawAudit)
			}
		}

		// 唯一冲突（大小写不敏感归一化后相同）-> 409 CONFLICT，不改库。
		conflictEmail := "SECOND@EXAMPLE.COM"
		env.audit.reset()
		_, appErr = env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{Email: &conflictEmail})
		requireCode(t, appErr, core.CodeConflict)
		if env.queryString("SELECT email FROM users WHERE id = ?", first.User.ID) != "new.admin@example.com" {
			t.Fatal("email changed on conflict")
		}
		if len(env.audit.snapshot()) != 0 {
			t.Fatalf("conflict wrote audit: %+v", env.audit.snapshot())
		}

		// 字段校验：非法 email / 过长 display_name；不写库。
		badEmail := "not-an-email"
		longName := strings.Repeat("名", identity.MaxDisplayNameScalars+1)
		_, appErr = env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{
			Email: &badEmail, DisplayName: &longName,
		})
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 2 ||
			appErr.Fields[0].Field != "display_name" || appErr.Fields[0].Code != core.FieldTooLong ||
			appErr.Fields[1].Field != "email" || appErr.Fields[1].Code != core.FieldInvalidFormat {
			t.Fatalf("validation fields = %+v", appErr.Fields)
		}

		// If-Match：弱标签/*/多值/非法/不匹配均为 412；匹配才更新并返回新 ETag。
		current, appErr := env.svc.UserByID(env.ctx, first.User.ID)
		if appErr != nil || current.ETag() == "" {
			t.Fatalf("UserByID: %+v %v", current, appErr)
		}
		goodName := "Precondition"
		for _, bad := range []string{"", "*", `W/"abc"`, `"a","b"`, `"wrong"`, `abc`} {
			bad := bad
			_, appErr = env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{
				DisplayName: &goodName, IfMatch: &bad,
			})
			requireCode(t, appErr, core.CodePreconditionFailed)
		}
		if env.queryString("SELECT display_name FROM users WHERE id = ?", first.User.ID) != "New Name" {
			t.Fatal("display_name changed on failed precondition")
		}
		oldETag := current.ETag()
		matched, appErr := env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{
			DisplayName: &goodName, IfMatch: &oldETag,
		})
		if appErr != nil || matched.DisplayName != goodName || matched.ETag() == oldETag {
			t.Fatalf("matched precondition = %+v err=%v", matched, appErr)
		}
		_, appErr = env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{
			DisplayName: &goodName, IfMatch: &oldETag,
		})
		requireCode(t, appErr, core.CodePreconditionFailed)

		// 并发更新不同字段：行锁/串行化保证都不丢失。
		env.audit.reset()
		email2 := "concurrent@example.com"
		display2 := "Concurrent"
		start := make(chan struct{})
		errs := make(chan *core.Error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, e := env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{Email: &email2})
			errs <- e
		}()
		go func() {
			defer wg.Done()
			<-start
			_, e := env.svc.UpdateProfile(env.ctx, first.User.ID, identity.ProfileUpdateInput{DisplayName: &display2})
			errs <- e
		}()
		close(start)
		wg.Wait()
		close(errs)
		for e := range errs {
			if e != nil {
				t.Fatalf("concurrent update failed: %v", e)
			}
		}
		if env.queryString("SELECT email FROM users WHERE id = ?", first.User.ID) != email2 ||
			env.queryString("SELECT display_name FROM users WHERE id = ?", first.User.ID) != display2 {
			t.Fatalf("concurrent updates lost: email=%q display=%q",
				env.queryString("SELECT email FROM users WHERE id = ?", first.User.ID),
				env.queryString("SELECT display_name FROM users WHERE id = ?", first.User.ID))
		}
		if len(env.audit.snapshot()) != 2 {
			t.Fatalf("concurrent update audit count = %d", len(env.audit.snapshot()))
		}

		// 软删除/不存在用户 -> 404；空 PATCH 保持原值。
		_, appErr = env.svc.UpdateProfile(env.ctx, second.User.ID, identity.ProfileUpdateInput{})
		if appErr != nil {
			t.Fatalf("empty patch: %v", appErr)
		}
		if env.queryString("SELECT email FROM users WHERE id = ?", second.User.ID) != second.User.Email {
			t.Fatal("empty patch changed email")
		}
		missingID := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99"
		_, appErr = env.svc.UpdateProfile(env.ctx, missingID, identity.ProfileUpdateInput{})
		requireCode(t, appErr, core.CodeNotFound)
	})
}

type fakeTOTPVerifier struct {
	mu    sync.Mutex
	ok    bool
	err   error
	calls []string
	codes []string
}

func (f *fakeTOTPVerifier) VerifyTOTP(_ context.Context, userID, code string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, userID)
	f.codes = append(f.codes, code)
	return f.ok, f.err
}

func (f *fakeTOTPVerifier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestChangePasswordFlowAndOldSessionRevocation(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		first := env.mustRegister("admin@example.com", testPassword, "Admin")
		login1 := env.mustLogin("admin@example.com", testPassword)
		login2 := env.mustLogin("admin@example.com", testPassword)
		if login1.Session == nil || login2.Session == nil {
			t.Fatal("login did not create sessions")
		}
		env.audit.reset()

		// 字段校验：当前口令缺失、新口令策略失败（字段 new_password）、非法 totp_code。
		_, appErr := env.svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{NewPassword: "short"})
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 2 ||
			appErr.Fields[0].Field != "current_password" || appErr.Fields[0].Code != core.FieldRequired ||
			appErr.Fields[1].Field != "new_password" || appErr.Fields[1].Code != core.FieldTooShort {
			t.Fatalf("change password validation fields = %+v", appErr.Fields)
		}
		_, appErr = env.svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2, TOTPCode: "12ab",
		})
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 1 || appErr.Fields[0].Field != "totp_code" || appErr.Fields[0].Code != core.FieldInvalidFormat {
			t.Fatalf("totp format fields = %+v", appErr.Fields)
		}
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 1 {
			t.Fatal("validation failure incremented generation")
		}

		// 当前口令错误 -> 401 UNAUTHENTICATED，不改库、不吊销会话、失败审计不含口令。
		_, appErr = env.svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: "wrong current password", NewPassword: testPassword2,
		})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 1 {
			t.Fatal("wrong current password incremented generation")
		}
		for _, token := range []string{login1.Session.Token, login2.Session.Token} {
			if _, err := env.svc.ValidateSession(env.ctx, token); err != nil {
				t.Fatalf("wrong current password revoked session: %v", err)
			}
		}
		failureEvents := env.audit.snapshot()
		if len(failureEvents) != 1 || failureEvents[0].Action != identity.AuditActionProfilePasswordFail ||
			failureEvents[0].Outcome != "failure" || failureEvents[0].Details["reason"] != "invalid_credentials" {
			t.Fatalf("failure audit = %+v", failureEvents)
		}
		rawFailure, _ := json.Marshal(failureEvents)
		if strings.Contains(string(rawFailure), "wrong current password") || strings.Contains(string(rawFailure), testPassword2) {
			t.Fatalf("failure audit leaked password: %s", rawFailure)
		}

		// 成功改密：递增代际、吊销全部旧会话（password_changed）、不签发新会话、不建 password_reset 挑战。
		env.audit.reset()
		beforePasswordChanged := env.queryInt("SELECT password_changed_at FROM users WHERE id = ?", first.User.ID)
		revoked, appErr := env.svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2,
		})
		if appErr != nil {
			t.Fatalf("ChangePassword: %v", appErr)
		}
		if revoked != 2 {
			t.Fatalf("revoked sessions = %d, want 2", revoked)
		}
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 2 {
			t.Fatalf("generation = %d, want 2", env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID))
		}
		afterPasswordChanged := env.queryInt("SELECT password_changed_at FROM users WHERE id = ?", first.User.ID)
		if afterPasswordChanged < beforePasswordChanged || afterPasswordChanged == 0 {
			t.Fatalf("password_changed_at = %d -> %d", beforePasswordChanged, afterPasswordChanged)
		}
		hash := env.queryString("SELECT password_hash FROM users WHERE id = ?", first.User.ID)
		if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") || strings.Contains(hash, testPassword2) {
			t.Fatalf("unexpected password hash shape %q", hash)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", first.User.ID); n != 0 {
			t.Fatalf("active sessions after change = %d", n)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_reason = 'password_changed'", first.User.ID); n != 2 {
			t.Fatalf("password_changed revoked sessions = %d", n)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", first.User.ID); n != 2 {
			t.Fatalf("total sessions after change = %d, want 2 (no new session)", n)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE user_id = ?", first.User.ID); n != 0 {
			t.Fatalf("password change created auth_challenges rows = %d", n)
		}
		for _, token := range []string{login1.Session.Token, login2.Session.Token} {
			if _, err := env.svc.ValidateSession(env.ctx, token); !errors.Is(err, identity.ErrSessionInvalid) {
				t.Fatalf("old session still valid: %v", err)
			}
		}
		events := env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionProfilePassword || events[0].Outcome != "success" ||
			events[0].Details["reason"] != "password_changed" || events[0].Details["new_generation"] != int64(2) {
			t.Fatalf("success audit = %+v", events)
		}
		rawSuccess, _ := json.Marshal(events)
		for _, secret := range []string{testPassword, testPassword2, hash} {
			if strings.Contains(string(rawSuccess), secret) {
				t.Fatalf("success audit leaked secret %q: %s", secret, rawSuccess)
			}
		}
		// 旧口令失败、新口令成功。
		if _, appErr := env.svc.Login(env.ctx, "admin@example.com", testPassword); appErr == nil || appErr.Code != core.CodeUnauthenticated {
			t.Fatalf("old password login = %v", appErr)
		}
		if res, appErr := env.svc.Login(env.ctx, "admin@example.com", testPassword2); appErr != nil || res.Session == nil {
			t.Fatalf("new password login = %+v err=%v", res, appErr)
		}
	})
}

func TestConcurrentPasswordChangeOnlyOneSucceeds(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		first := env.mustRegister("admin@example.com", testPassword, "Admin")
		env.fh.delay = 5 * time.Millisecond
		start := make(chan struct{})
		type outcome struct {
			revoked int64
			appErr  *core.Error
		}
		results := make(chan outcome, 2)
		for _, newPassword := range []string{testPassword2, "third long passphrase value"} {
			newPassword := newPassword
			go func() {
				<-start
				revoked, appErr := env.svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
					CurrentPassword: testPassword, NewPassword: newPassword,
				})
				results <- outcome{revoked: revoked, appErr: appErr}
			}()
		}
		close(start)
		var successes, failures int
		for i := 0; i < 2; i++ {
			out := <-results
			if out.appErr == nil {
				successes++
			} else if out.appErr.Code == core.CodeUnauthenticated {
				failures++
			} else {
				t.Fatalf("unexpected concurrent change error: %v", out.appErr)
			}
		}
		if successes != 1 || failures != 1 {
			t.Fatalf("concurrent change successes=%d failures=%d", successes, failures)
		}
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 2 {
			t.Fatalf("generation = %d, want 2", env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID))
		}
		var successAudits int
		for _, ev := range env.audit.snapshot() {
			if ev.Action == identity.AuditActionProfilePassword && ev.Outcome == "success" {
				successAudits++
			}
		}
		if successAudits != 1 {
			t.Fatalf("success audit count = %d, want 1", successAudits)
		}
	})
}

func TestChangePasswordTOTPHookFailClosed(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		first := env.mustRegister("admin@example.com", testPassword, "Admin")
		login := env.mustLogin("admin@example.com", testPassword)
		env.exec(`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
			VALUES (?, '{"v":1}', 1, 1, NULL, 1, 1)`, first.User.ID)
		env.writeSettings(`{"security":{"otp_enabled":true}}`)
		env.audit.reset()

		// 未注入 TOTP 校验器：即使提交正确格式验证码也 503 fail-closed，不改口令/不吊销会话。
		_, appErr := env.svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2, TOTPCode: "123456",
		})
		requireCode(t, appErr, core.CodeServiceUnavailable)
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 1 ||
			env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", first.User.ID) != 1 {
			t.Fatal("TOTP unavailable changed password/session state")
		}
		if _, err := env.svc.ValidateSession(env.ctx, login.Session.Token); err != nil {
			t.Fatalf("TOTP unavailable revoked session: %v", err)
		}
		events := env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionProfilePasswordFail ||
			events[0].Details["reason"] != "totp_unavailable" {
			t.Fatalf("TOTP unavailable audit = %+v", events)
		}

		// 注入校验器（#51 接线点）：错误/错误/不可用/成功。
		verifier := &fakeTOTPVerifier{}
		svc := env.serviceWith(identity.WithTOTPVerifier(verifier))

		// 当前口令错误优先，不调用 TOTP 校验器。
		_, appErr = svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: "wrong password value", NewPassword: testPassword2, TOTPCode: "123456",
		})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if verifier.count() != 0 {
			t.Fatalf("TOTP verifier called after wrong current password: %d", verifier.count())
		}

		// 缺失/非法 TOTP 码 -> 422，未调用校验器。
		_, appErr = svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2,
		})
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 1 || appErr.Fields[0].Field != "totp_code" || appErr.Fields[0].Code != core.FieldRequired {
			t.Fatalf("missing totp fields = %+v", appErr.Fields)
		}
		_, appErr = svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2, TOTPCode: "12345",
		})
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 1 || appErr.Fields[0].Field != "totp_code" || appErr.Fields[0].Code != core.FieldInvalidFormat {
			t.Fatalf("invalid totp fields = %+v", appErr.Fields)
		}
		if verifier.count() != 0 {
			t.Fatalf("TOTP verifier called for invalid format: %d", verifier.count())
		}

		// 校验器返回错误 -> 503 fail-closed；返回 false -> 401；均不改库。
		env.audit.reset()
		verifier.err = errors.New("totp backend unavailable")
		_, appErr = svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2, TOTPCode: "123456",
		})
		requireCode(t, appErr, core.CodeServiceUnavailable)
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 1 {
			t.Fatal("TOTP backend error changed generation")
		}
		verifier.err = nil
		verifier.ok = false
		_, appErr = svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2, TOTPCode: "654321",
		})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 1 {
			t.Fatal("invalid TOTP changed generation")
		}
		if verifier.count() != 2 {
			t.Fatalf("verifier calls = %d, want 2", verifier.count())
		}
		for i, ev := range env.audit.snapshot() {
			if ev.Action != identity.AuditActionProfilePasswordFail {
				t.Fatalf("audit[%d] action = %s", i, ev.Action)
			}
		}

		// 有效 TOTP -> 改密成功；verifier 收到 userID 与 code。
		verifier.ok = true
		_, appErr = svc.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword, NewPassword: testPassword2, TOTPCode: "654321",
		})
		if appErr != nil {
			t.Fatalf("valid TOTP change password: %v", appErr)
		}
		if verifier.calls[len(verifier.calls)-1] != first.User.ID || verifier.codes[len(verifier.codes)-1] != "654321" {
			t.Fatalf("verifier args = %v / %v", verifier.calls, verifier.codes)
		}
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", first.User.ID) != 2 {
			t.Fatal("valid TOTP change did not increment generation")
		}

		// otp_enabled=false 时已存在 user_totp.enabled=1 暂停强制，无需校验器即可改密。
		env.writeSettings(`{"security":{"otp_enabled":false}}`)
		svcNoVerifier := env.serviceWith()
		_, appErr = svcNoVerifier.ChangePassword(env.ctx, first.User.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword2, NewPassword: "final long passphrase value",
		})
		if appErr != nil {
			t.Fatalf("otp_enabled=false change password: %v", appErr)
		}
	})
}
