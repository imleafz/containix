package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 / 安全基线 §3.2 固定 HMAC-SHA1 兼容常见 authenticator
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

// TOTP 参数与固定常量（安全基线 §3.2 / ADR 0016）。
const (
	// TOTPSecretBytes 是 TOTP secret 的随机字节数（20 字节 / 160 位）。
	TOTPSecretBytes = 20
	// TOTPPeriodSeconds 是 TOTP 时间步周期（30 秒）。
	TOTPPeriodSeconds = 30
	// TOTPPeriodMillis 是 TOTP 时间步周期（毫秒）。
	TOTPPeriodMillis int64 = TOTPPeriodSeconds * 1000
	// TOTPDigits 是 TOTP 验证码位数。
	TOTPDigits = 6
	// TOTPAlgorithm 是 otpauth URI 的算法标识。
	TOTPAlgorithm = "SHA1"
	// TOTPIssuer 是 otpauth URI 的 issuer 与标签前缀。
	TOTPIssuer = "Containix"
	// TOTPWindowSteps 是验证窗口前后允许的步数（±1 步，最多 3 个候选）。
	TOTPWindowSteps = 1
	// TOTPQRCodeSize 是校验二维码 PNG 边长（像素）。
	TOTPQRCodeSize = 256

	totpCodeModulo = 1_000_000
)

// TOTP / MFA 审计动作名（与 internal/audit #66 闭集逐字一致）。
const (
	AuditActionMFAVerified    = "auth.mfa.verified"
	AuditActionMFAFailed      = "auth.mfa.failed"
	AuditActionTOTPEnabled    = "auth.totp.enabled"
	AuditActionTOTPDisabled   = "auth.totp.disabled"
	AuditActionTOTPAdminReset = "auth.totp.admin_reset"
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// TOTPSetupResult 是 POST /api/v1/totp/setup 的结果；Secret/OTPAuthURI/QRCodeDataURI
// 仅在本次响应返回一次，绝不落库明文或写日志/审计。
type TOTPSetupResult struct {
	Secret        string
	OTPAuthURI    string
	QRCodeDataURI string
}

// TOTPVerifyResult 是 POST /api/v1/totp/verify 的结果/状态。
type TOTPVerifyResult struct {
	Valid       bool
	Enabled     bool
	ConfirmedAt core.Millis
}

// TOTPSessionResult 是启用/禁用 TOTP 后轮换会话的结果。Session.Token 仅用于
// 当前响应写入 Cookie，不落库/不输出 JSON/日志。
type TOTPSessionResult struct {
	Session     Session
	Enabled     bool
	ConfirmedAt core.Millis
}

// VerifyMFAInput 是 POST /api/v1/auth/verify-mfa 的输入。
type VerifyMFAInput struct {
	ChallengeToken string
	TOTPCode       string
}

// VerifyMFAResult 是 MFA 校验成功后的新会话与用户公开视图。
type VerifyMFAResult struct {
	Session Session
	User    User
}

type totpRow struct {
	secretEncrypted string
	enabled         int64
	confirmedAt     core.Millis
	lastUsedAt      core.Millis
	updatedAt       core.Millis
}

// EncodeTOTPSecret 将 20 字节 secret 编码为无填充 base32（RFC 4648 大写字母表）。
func EncodeTOTPSecret(secret []byte) string {
	return totpBase32.EncodeToString(secret)
}

// DecodeTOTPSecret 严格解码无填充 base32 secret 并要求恰好 20 字节且编码规范。
func DecodeTOTPSecret(encoded string) ([]byte, error) {
	if encoded == "" || strings.ContainsAny(encoded, "= \t\r\n") {
		return nil, errors.New("identity: invalid totp secret encoding")
	}
	raw, err := totpBase32.DecodeString(encoded)
	if err != nil || len(raw) != TOTPSecretBytes {
		return nil, errors.New("identity: invalid totp secret encoding")
	}
	if totpBase32.EncodeToString(raw) != encoded {
		return nil, errors.New("identity: non-canonical totp secret encoding")
	}
	return raw, nil
}

// TOTPTimeStep 返回 Unix 毫秒时间对应的时间步（T0=0、30 秒周期）。
func TOTPTimeStep(unixMillis int64) int64 {
	if unixMillis < 0 {
		return 0
	}
	return unixMillis / TOTPPeriodMillis
}

// TOTPCodeForStep 按 RFC 4226/6238 计算指定时间步的 6 位 TOTP 验证码。
func TOTPCodeForStep(secret []byte, step int64) string {
	if len(secret) == 0 || step < 0 {
		return ""
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binaryCode := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	code := binaryCode % totpCodeModulo
	return fmt.Sprintf("%0*d", TOTPDigits, code)
}

// GenerateTOTPCode 按给定 base32 secret 与时间计算 6 位 TOTP 验证码（供测试与工具使用）。
func GenerateTOTPCode(secretBase32 string, at time.Time) (string, error) {
	secret, err := DecodeTOTPSecret(secretBase32)
	if err != nil {
		return "", err
	}
	defer clear(secret)
	return TOTPCodeForStep(secret, TOTPTimeStep(at.UnixMilli())), nil
}

// BuildOTPAuthURI 按安全基线 §3.2 固定格式构造 otpauth URI。
func BuildOTPAuthURI(email, secretBase32 string) string {
	label := url.PathEscape(TOTPIssuer + ":" + email)
	return "otpauth://totp/" + label + "?secret=" + secretBase32 +
		"&issuer=" + TOTPIssuer + "&algorithm=" + TOTPAlgorithm +
		fmt.Sprintf("&digits=%d&period=%d", TOTPDigits, TOTPPeriodSeconds)
}

// matchTOTPStep 在 t-1/t/t+1 三个候选内以常量时间比较验证码，返回匹配的时间步。
// 不提前退出，避免通过响应时间泄露命中位置。
func matchTOTPStep(secret []byte, code string, unixMillis int64) (int64, bool) {
	current := TOTPTimeStep(unixMillis)
	matched := int64(-1)
	for delta := int64(-TOTPWindowSteps); delta <= TOTPWindowSteps; delta++ {
		step := current + delta
		if step < 0 {
			continue
		}
		expected := TOTPCodeForStep(secret, step)
		eq := subtle.ConstantTimeCompare([]byte(code), []byte(expected))
		mask := int64(-eq)
		matched = (matched & ^mask) | (step & mask)
	}
	if matched < 0 {
		return 0, false
	}
	return matched, true
}

func totpQRDataURI(uri string) (string, error) {
	png, err := qrcode.Encode(uri, qrcode.Medium, TOTPQRCodeSize)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

func mapCryptoAvailabilityError(err error) *core.Error {
	switch {
	case errors.Is(err, crypto.ErrKeyringMissing),
		errors.Is(err, crypto.ErrKeyExpired),
		errors.Is(err, crypto.ErrKeyRetired),
		errors.Is(err, crypto.ErrKeyNotFound),
		errors.Is(err, crypto.ErrProviderUnavailable):
		return core.Wrap(core.CodeServiceUnavailable, err)
	default:
		return core.Wrap(core.CodeInternalError, err)
	}
}

func totpContext(userID string) (string, *core.Error) {
	ctx, err := crypto.EnvelopeContext("user_totp", "secret_encrypted", userID)
	if err != nil {
		return "", core.Wrap(core.CodeInternalError, err)
	}
	return ctx, nil
}

func (s *Service) encryptTOTPSecret(secret []byte, userID string) (string, *core.Error) {
	ctx, appErr := totpContext(userID)
	if appErr != nil {
		return "", appErr
	}
	encrypted, err := s.suite.Encrypt(secret, ctx)
	if err != nil {
		return "", mapCryptoAvailabilityError(err)
	}
	return encrypted, nil
}

func (s *Service) decryptTOTPSecret(encrypted, userID string) ([]byte, *core.Error) {
	ctx, appErr := totpContext(userID)
	if appErr != nil {
		return nil, appErr
	}
	plain, err := s.suite.Decrypt(encrypted, ctx)
	if err != nil {
		return nil, mapCryptoAvailabilityError(err)
	}
	if len(plain) != TOTPSecretBytes {
		clear(plain)
		return nil, core.Wrap(core.CodeInternalError, errors.New("identity: invalid stored totp secret length"))
	}
	return plain, nil
}

// validateTOTPCodeField 校验 6 位数字验证码字段（返回 422 字段错误）。
func validateTOTPCodeField(code string) []core.FieldError {
	if code == "" {
		return []core.FieldError{{Field: "totp_code", Code: core.FieldRequired, Message: "totp_code is required"}}
	}
	if !validTOTPCode(code) {
		return []core.FieldError{{Field: "totp_code", Code: core.FieldInvalidFormat, Message: "totp_code must be 6 digits"}}
	}
	return nil
}

func (s *Service) selectTOTPRow(ctx context.Context, q querier, userID string, forUpdate bool) (totpRow, error) {
	suffix := ""
	if forUpdate && s.db.Dialect() == store.DialectPostgres {
		suffix = " FOR UPDATE"
	}
	var row totpRow
	err := q.QueryRow(ctx,
		"SELECT secret_encrypted, enabled, confirmed_at, last_used_at, updated_at FROM user_totp WHERE user_id = ?"+suffix,
		userID).Scan(&row.secretEncrypted, &row.enabled, &row.confirmedAt, &row.lastUsedAt, &row.updatedAt)
	return row, err
}

func (s *Service) lockUserTx(ctx context.Context, tx store.Tx, userID string) (userRecord, *core.Error) {
	suffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		suffix = " FOR UPDATE"
	}
	rec, err := scanUserRecord(tx.QueryRow(ctx,
		"SELECT "+userSelectColumns+" FROM users WHERE id = ? AND deleted_at IS NULL"+suffix, userID))
	if errors.Is(err, store.ErrNoRows) {
		return userRecord{}, core.New(core.CodeUnauthenticated)
	}
	if err != nil {
		return userRecord{}, errInternal(err)
	}
	if !rec.IsActive {
		return userRecord{}, core.New(core.CodeUnauthenticated)
	}
	return rec, nil
}

// validateSessionForRotationTx 按安全基线 §2.2 校验当前会话在事务内仍然有效
// （未吊销、未过期、未空闲超时、代际匹配且用户活跃未删除）。
func (s *Service) validateSessionForRotationTx(ctx context.Context, tx store.Tx, sessionID, userID string, userGeneration int64, nowMS int64) *core.Error {
	if sessionID == "" {
		return core.New(core.CodeUnauthenticated)
	}
	var (
		rowUserID                      string
		generation                     int64
		createdAt, expiresAt, lastSeen core.Millis
		revokedAt                      core.Millis
		revokedReason                  string
	)
	err := tx.QueryRow(ctx,
		`SELECT user_id, generation, created_at, expires_at, last_seen_at, revoked_at, COALESCE(revoked_reason, '')
		 FROM user_sessions WHERE id = ?`, sessionID).
		Scan(&rowUserID, &generation, &createdAt, &expiresAt, &lastSeen, &revokedAt, &revokedReason)
	if errors.Is(err, store.ErrNoRows) {
		return core.New(core.CodeUnauthenticated)
	}
	if err != nil {
		return errInternal(err)
	}
	idleBase := lastSeen
	if idleBase.IsZero() {
		idleBase = createdAt
	}
	if rowUserID != userID || !revokedAt.IsZero() || revokedReason != "" ||
		int64(expiresAt) <= nowMS ||
		nowMS-int64(idleBase) > SessionIdleTimeout.Milliseconds() ||
		generation != userGeneration {
		return core.New(core.CodeUnauthenticated)
	}
	return nil
}

// rotateAfterTOTPChangeTx 递增会话代际、吊销全部会话（含当前会话，条件更新保证
// 并发登出/轮换时不会从未吊销会话签发新会话）并签发全新会话。
func (s *Service) rotateAfterTOTPChangeTx(ctx context.Context, tx store.Tx, rec userRecord, sessionID, reason string, nowMS int64, singleSession bool) (Session, int64, int64, *core.Error) {
	res, err := tx.Exec(ctx,
		"UPDATE users SET session_generation = session_generation + 1, updated_at = ? WHERE id = ? AND deleted_at IS NULL AND is_active = 1",
		nowMS, rec.ID)
	if err != nil {
		return Session{}, 0, 0, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return Session{}, 0, 0, core.New(core.CodeUnauthenticated)
	}
	var newGeneration int64
	if err := tx.QueryRow(ctx, "SELECT session_generation FROM users WHERE id = ?", rec.ID).Scan(&newGeneration); err != nil {
		return Session{}, 0, 0, errInternal(err)
	}
	// 当前会话必须仍处于活跃状态并由本次操作吊销；并发登出/轮换时影响 0 行即回滚。
	// 注意：递增 generation 后仍以 id+revoked_at 条件吊销旧会话行。
	res, err = tx.Exec(ctx,
		"UPDATE user_sessions SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
		nowMS, reason, sessionID, rec.ID)
	if err != nil {
		return Session{}, 0, 0, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return Session{}, 0, 0, core.New(core.CodeUnauthenticated)
	}
	remaining, err := s.revokeUserSessionsTx(ctx, tx, rec.ID, reason, nowMS)
	if err != nil {
		return Session{}, 0, 0, errInternal(err)
	}
	session, appErr := s.issueSessionInTx(ctx, tx, rec.ID, singleSession, false, nowMS, nil)
	if appErr != nil {
		return Session{}, 0, 0, appErr
	}
	return session, newGeneration, 1 + remaining, nil
}

// SetupTOTP 为已认证用户生成待确认 TOTP secret：
//   - security.otp_enabled=false 返回 403 FEATURE_DISABLED；
//   - 已启用（enabled=1）返回 409 TOTP_ALREADY_ENABLED；
//   - 未启用但存在待确认 secret 时覆盖 secret_encrypted 并清空 confirmed_at/last_used_at；
//   - secret 为 CryptoSuite 随机源生成的 20 字节，经 v1 信封加密存于
//     user_totp.secret_encrypted（上下文 containix:v1:user_totp.secret_encrypted:<user_id>）；
//   - secret/URI/二维码仅本次返回，绝不落库明文/写审计/日志。
func (s *Service) SetupTOTP(ctx context.Context, userID string) (TOTPSetupResult, *core.Error) {
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return TOTPSetupResult{}, appErr
	}
	if !settings.OTPEnabled {
		return TOTPSetupResult{}, core.New(core.CodeFeatureDisabled)
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return TOTPSetupResult{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, appErr := s.lockUserTx(ctx, tx, userID)
	if appErr != nil {
		return TOTPSetupResult{}, appErr
	}
	existingTOTP := false
	if row, err := s.selectTOTPRow(ctx, tx, userID, true); err == nil {
		existingTOTP = true
		if row.enabled == 1 {
			return TOTPSetupResult{}, core.New(core.CodeTOTPAlreadyEnabled)
		}
	} else if !errors.Is(err, store.ErrNoRows) {
		return TOTPSetupResult{}, errInternal(err)
	}
	secret, err := s.random(TOTPSecretBytes)
	if err != nil || len(secret) != TOTPSecretBytes {
		return TOTPSetupResult{}, errInternal(errors.New("identity: totp random source failed"))
	}
	defer clear(secret)
	encrypted, appErr := s.encryptTOTPSecret(secret, userID)
	if appErr != nil {
		return TOTPSetupResult{}, appErr
	}
	secretBase32 := EncodeTOTPSecret(secret)
	uri := BuildOTPAuthURI(rec.Email, secretBase32)
	qrDataURI, err := totpQRDataURI(uri)
	if err != nil {
		return TOTPSetupResult{}, errInternal(err)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return TOTPSetupResult{}, errInternal(err)
	}
	var res store.Result
	if existingTOTP {
		res, err = tx.Exec(ctx,
			`UPDATE user_totp SET secret_encrypted = ?, enabled = 0, confirmed_at = NULL,
			   last_used_at = NULL, updated_at = ?
			 WHERE user_id = ? AND enabled = 0`,
			encrypted, nowMS, userID)
	} else {
		res, err = tx.Exec(ctx,
			`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
			 VALUES (?, ?, 0, NULL, NULL, ?, ?)`,
			userID, encrypted, nowMS, nowMS)
	}
	if err != nil {
		return TOTPSetupResult{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return TOTPSetupResult{}, core.New(core.CodeTOTPAlreadyEnabled)
	}
	if err := tx.Commit(ctx); err != nil {
		return TOTPSetupResult{}, errInternal(err)
	}
	committed = true
	return TOTPSetupResult{Secret: secretBase32, OTPAuthURI: uri, QRCodeDataURI: qrDataURI}, nil
}

// VerifySetupTOTP 校验待确认/已配置 secret 的 TOTP 验证码并返回当前状态；
// 仅校验不改库（不消费 last_used_at，供注册流程测试验证码）。
func (s *Service) VerifySetupTOTP(ctx context.Context, userID, code string) (TOTPVerifyResult, *core.Error) {
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return TOTPVerifyResult{}, appErr
	}
	if !settings.OTPEnabled {
		return TOTPVerifyResult{}, core.New(core.CodeFeatureDisabled)
	}
	if fields := validateTOTPCodeField(code); len(fields) > 0 {
		return TOTPVerifyResult{}, core.ValidationError(fields...)
	}
	rec, err := s.findUserByIDWith(ctx, s.db, userID)
	if errors.Is(err, store.ErrNoRows) || (err == nil && (!rec.IsActive || !rec.DeletedAt.IsZero())) {
		return TOTPVerifyResult{}, core.New(core.CodeUnauthenticated)
	}
	if err != nil {
		return TOTPVerifyResult{}, errInternal(err)
	}
	row, err := s.selectTOTPRow(ctx, s.db, userID, false)
	if errors.Is(err, store.ErrNoRows) {
		return TOTPVerifyResult{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return TOTPVerifyResult{}, errInternal(err)
	}
	secret, appErr := s.decryptTOTPSecret(row.secretEncrypted, userID)
	if appErr != nil {
		return TOTPVerifyResult{}, appErr
	}
	defer clear(secret)
	nowMS, err := s.currentMillis(ctx, s.db)
	if err != nil {
		return TOTPVerifyResult{}, errInternal(err)
	}
	step, ok := matchTOTPStep(secret, code, nowMS)
	if !ok {
		return TOTPVerifyResult{}, core.New(core.CodeUnauthenticated)
	}
	// 校验端点不消费验证码/不改库，但对已使用过的步边界仍按重放拒绝（待确认行
	// last_used_at 由 setup 清空，不影响 setup→verify→enable 使用同一当前码）。
	if !row.lastUsedAt.IsZero() && int64(row.lastUsedAt) >= step*TOTPPeriodMillis {
		return TOTPVerifyResult{}, core.New(core.CodeUnauthenticated)
	}
	return TOTPVerifyResult{Valid: true, Enabled: row.enabled == 1, ConfirmedAt: row.confirmedAt}, nil
}

// EnableTOTP 启用待确认 TOTP：
//   - 校验当前会话与验证码（±1 步、常量时间、重放保护 via last_used_at 条件更新）；
//   - 置 enabled=1、confirmed_at=now、last_used_at=step*30000；
//   - 递增 session_generation、吊销全部旧会话（totp_changed）并签发全新会话；
//   - 写审计 auth.totp.enabled（不含 secret）。
func (s *Service) EnableTOTP(ctx context.Context, userID, sessionID, code string) (TOTPSessionResult, *core.Error) {
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	if !settings.OTPEnabled {
		return TOTPSessionResult{}, core.New(core.CodeFeatureDisabled)
	}
	if fields := validateTOTPCodeField(code); len(fields) > 0 {
		return TOTPSessionResult{}, core.ValidationError(fields...)
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, appErr := s.lockUserTx(ctx, tx, userID)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	if appErr := s.validateSessionForRotationTx(ctx, tx, sessionID, userID, rec.SessionGeneration, nowMS); appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	row, err := s.selectTOTPRow(ctx, tx, userID, true)
	if errors.Is(err, store.ErrNoRows) {
		return TOTPSessionResult{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	if row.enabled == 1 {
		return TOTPSessionResult{}, core.New(core.CodeTOTPAlreadyEnabled)
	}
	secret, appErr := s.decryptTOTPSecret(row.secretEncrypted, userID)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	defer clear(secret)
	step, ok := matchTOTPStep(secret, code, nowMS)
	if !ok {
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}
	boundary := step * TOTPPeriodMillis
	res, err := tx.Exec(ctx,
		`UPDATE user_totp SET enabled = 1, confirmed_at = ?, last_used_at = ?, updated_at = ?
		 WHERE user_id = ? AND enabled = 0 AND (last_used_at IS NULL OR last_used_at < ?)`,
		nowMS, boundary, nowMS, userID, boundary)
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}
	session, newGeneration, revoked, appErr := s.rotateAfterTOTPChangeTx(ctx, tx, rec, sessionID, string(RevokeReasonTOTPChanged), nowMS, settings.SingleSession)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	if err := tx.Commit(ctx); err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	committed = true
	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionTOTPEnabled, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "user", ResourceID: userID,
		Details: map[string]any{
			"reason": string(RevokeReasonTOTPChanged), "revoked_sessions": revoked, "new_generation": newGeneration,
		},
	}); err != nil {
		return TOTPSessionResult{}, errServiceUnavailable(err)
	}
	return TOTPSessionResult{Session: session, Enabled: true, ConfirmedAt: core.Millis(nowMS)}, nil
}

// DisableTOTP 禁用当前用户 TOTP：需当前口令 + 有效 TOTP（重放保护）；
// 删除 user_totp 行、递增 session_generation、吊销全部旧会话（totp_changed）
// 并签发全新会话；写审计 auth.totp.disabled。
func (s *Service) DisableTOTP(ctx context.Context, userID, sessionID, currentPassword, code string) (TOTPSessionResult, *core.Error) {
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	if !settings.OTPEnabled {
		return TOTPSessionResult{}, core.New(core.CodeFeatureDisabled)
	}
	fields := make([]core.FieldError, 0, 2)
	if currentPassword == "" {
		fields = append(fields, core.FieldError{
			Field: "current_password", Code: core.FieldRequired, Message: "current_password is required",
		})
	} else if len(currentPassword) > crypto.MaxPasswordBytes {
		fields = append(fields, core.FieldError{
			Field: "current_password", Code: core.FieldTooLong, Message: "current_password must not exceed 1024 UTF-8 bytes",
		})
	}
	fields = append(fields, validateTOTPCodeField(code)...)
	if len(fields) > 0 {
		return TOTPSessionResult{}, core.ValidationError(fields...)
	}
	rec, err := s.findUserByIDWith(ctx, s.db, userID)
	if errors.Is(err, store.ErrNoRows) || (err == nil && (!rec.IsActive || !rec.DeletedAt.IsZero() || rec.PasswordHash == "")) {
		if dummyErr := s.verifyDummyPassword(ctx, []byte(currentPassword)); dummyErr != nil {
			return TOTPSessionResult{}, dummyErr
		}
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	ok, _, verifyErr := s.verifyPassword(ctx, []byte(currentPassword), rec.PasswordHash)
	if verifyErr != nil {
		return TOTPSessionResult{}, verifyErr
	}
	if !ok {
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	locked, appErr := s.lockUserTx(ctx, tx, userID)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	if locked.PasswordHash != rec.PasswordHash {
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	if appErr := s.validateSessionForRotationTx(ctx, tx, sessionID, userID, locked.SessionGeneration, nowMS); appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	row, err := s.selectTOTPRow(ctx, tx, userID, true)
	if errors.Is(err, store.ErrNoRows) {
		return TOTPSessionResult{}, core.New(core.CodeConflict)
	}
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	if row.enabled != 1 {
		return TOTPSessionResult{}, core.New(core.CodeConflict)
	}
	secret, appErr := s.decryptTOTPSecret(row.secretEncrypted, userID)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	defer clear(secret)
	step, matched := matchTOTPStep(secret, code, nowMS)
	if !matched {
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}
	boundary := step * TOTPPeriodMillis
	res, err := tx.Exec(ctx,
		`UPDATE user_totp SET last_used_at = ?, updated_at = ?
		 WHERE user_id = ? AND enabled = 1 AND (last_used_at IS NULL OR last_used_at < ?)`,
		boundary, nowMS, userID, boundary)
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}
	res, err = tx.Exec(ctx, "DELETE FROM user_totp WHERE user_id = ? AND enabled = 1", userID)
	if err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return TOTPSessionResult{}, core.New(core.CodeUnauthenticated)
	}
	session, newGeneration, revoked, appErr := s.rotateAfterTOTPChangeTx(ctx, tx, locked, sessionID, string(RevokeReasonTOTPChanged), nowMS, settings.SingleSession)
	if appErr != nil {
		return TOTPSessionResult{}, appErr
	}
	if err := tx.Commit(ctx); err != nil {
		return TOTPSessionResult{}, errInternal(err)
	}
	committed = true
	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionTOTPDisabled, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "user", ResourceID: userID,
		Details: map[string]any{
			"reason": string(RevokeReasonTOTPChanged), "revoked_sessions": revoked, "new_generation": newGeneration,
		},
	}); err != nil {
		return TOTPSessionResult{}, errServiceUnavailable(err)
	}
	return TOTPSessionResult{Session: session, Enabled: false}, nil
}

// AdminUnbindTOTP 由管理员（路由层要求 user:update）解绑目标用户 TOTP：
//   - 不受 security.otp_enabled 限制，可清理暂停强制或待确认的 user_totp 行；
//   - 删除行、递增 session_generation、吊销全部会话（totp_admin_reset）并写
//     强制审计 auth.totp.admin_reset；
//   - 目标不存在/已软删除返回 404；目标无 TOTP 行时幂等成功（无状态变化/不写审计/不签发会话）。
func (s *Service) AdminUnbindTOTP(ctx context.Context, actorID, targetUserID string) *core.Error {
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	suffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		suffix = " FOR UPDATE"
	}
	var deletedAt core.Millis
	err = tx.QueryRow(ctx, "SELECT deleted_at FROM users WHERE id = ?"+suffix, targetUserID).Scan(&deletedAt)
	if errors.Is(err, store.ErrNoRows) {
		return core.New(core.CodeNotFound)
	}
	if err != nil {
		return errInternal(err)
	}
	if !deletedAt.IsZero() {
		return core.New(core.CodeNotFound)
	}
	row, err := s.selectTOTPRow(ctx, tx, targetUserID, true)
	if errors.Is(err, store.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return errInternal(err)
		}
		committed = true
		return nil
	}
	if err != nil {
		return errInternal(err)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return errInternal(err)
	}
	res, err := tx.Exec(ctx, "DELETE FROM user_totp WHERE user_id = ?", targetUserID)
	if err != nil {
		return errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return core.New(core.CodeNotFound)
	}
	res, err = tx.Exec(ctx,
		"UPDATE users SET session_generation = session_generation + 1, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
		nowMS, targetUserID)
	if err != nil {
		return errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return core.New(core.CodeNotFound)
	}
	var newGeneration int64
	if err := tx.QueryRow(ctx, "SELECT session_generation FROM users WHERE id = ?", targetUserID).Scan(&newGeneration); err != nil {
		return errInternal(err)
	}
	revoked, err := s.revokeUserSessionsTx(ctx, tx, targetUserID, string(RevokeReasonTOTPAdminReset), nowMS)
	if err != nil {
		return errInternal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errInternal(err)
	}
	committed = true
	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionTOTPAdminReset, Outcome: "success", ActorType: "user", ActorID: actorID,
		ResourceType: "user", ResourceID: targetUserID,
		Details: map[string]any{
			"reason": string(RevokeReasonTOTPAdminReset), "revoked_sessions": revoked,
			"new_generation": newGeneration, "was_enabled": row.enabled == 1,
		},
	}); err != nil {
		return errServiceUnavailable(err)
	}
	return nil
}

// VerifyTOTP 实现 TOTPVerifier（#52 自助改密钩子）：仅对 enabled=1 用户校验，
// 成功时以条件更新写入 last_used_at 拒绝重放；错误/重放返回 (false, nil)，
// 密钥环/解密不可用返回 error（调用方 fail-closed 503）。
func (s *Service) VerifyTOTP(ctx context.Context, userID string, code string) (bool, error) {
	if !validTOTPCode(code) {
		return false, nil
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return false, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	row, err := s.selectTOTPRow(ctx, tx, userID, true)
	if errors.Is(err, store.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if row.enabled != 1 {
		return false, nil
	}
	secret, appErr := s.decryptTOTPSecret(row.secretEncrypted, userID)
	if appErr != nil {
		return false, appErr
	}
	defer clear(secret)
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return false, err
	}
	step, ok := matchTOTPStep(secret, code, nowMS)
	if !ok {
		return false, nil
	}
	boundary := step * TOTPPeriodMillis
	res, err := tx.Exec(ctx,
		`UPDATE user_totp SET last_used_at = ?, updated_at = ?
		 WHERE user_id = ? AND enabled = 1 AND (last_used_at IS NULL OR last_used_at < ?)`,
		boundary, nowMS, userID, boundary)
	if err != nil {
		return false, err
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return false, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	committed = true
	return true, nil
}

var _ TOTPVerifier = (*Service)(nil)

func (s *Service) recordMFAFailed(ctx context.Context, userID, reason string) error {
	actorType, actorID := "anonymous", ""
	resourceType, resourceID := "", ""
	if userID != "" {
		actorType, actorID = "user", userID
		resourceType, resourceID = "user", userID
	}
	return s.recordAudit(ctx, AuditEvent{
		Action: AuditActionMFAFailed, Outcome: "failure", ActorType: actorType, ActorID: actorID,
		ResourceType: resourceType, ResourceID: resourceID,
		Details: map[string]any{"reason": reason},
	})
}

// VerifyMFA 完成登录 MFA 预认证（安全基线 §2.4 第 2 步）：
//   - security.otp_enabled=false 返回 403 FEATURE_DISABLED（不接受 TOTP 预认证）；
//   - 先校验预认证挑战有效（未消费、未过期、attempts<5、用户活跃未删除且
//     password_changed_at 不晚于挑战创建）；
//   - TOTP 错误不消耗挑战，原子条件递增 attempts（影响 0 行拒绝；5 次后失效）；
//   - 仅 TOTP 正确且重放检查通过才条件消费挑战（影响 1 行）、更新 last_used_at，
//     同事务创建全新会话（single_session 先吊销旧会话）；
//   - 事务失败回滚不消费挑战；并发请求至多一个成功。
func (s *Service) VerifyMFA(ctx context.Context, in VerifyMFAInput) (VerifyMFAResult, *core.Error) {
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return VerifyMFAResult{}, appErr
	}
	if !settings.OTPEnabled {
		return VerifyMFAResult{}, core.New(core.CodeFeatureDisabled)
	}
	if fields := validateTOTPCodeField(in.TOTPCode); len(fields) > 0 {
		return VerifyMFAResult{}, core.ValidationError(fields...)
	}
	if !httpx.IsValidChallengeToken(in.ChallengeToken) {
		if err := s.recordMFAFailed(ctx, "", "invalid_challenge"); err != nil {
			return VerifyMFAResult{}, errServiceUnavailable(err)
		}
		return VerifyMFAResult{}, core.New(core.CodeUnauthenticated)
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	failRollback := func(userID, reason string) (VerifyMFAResult, *core.Error) {
		_ = tx.Rollback(ctx)
		if err := s.recordMFAFailed(ctx, userID, reason); err != nil {
			return VerifyMFAResult{}, errServiceUnavailable(err)
		}
		return VerifyMFAResult{}, core.New(core.CodeUnauthenticated)
	}

	var (
		challengeID string
		chUserID    string
		attempts    int64
		expiresAt   core.Millis
		consumedAt  core.Millis
		createdAt   core.Millis
	)
	err = tx.QueryRow(ctx,
		`SELECT id, user_id, attempts, expires_at, consumed_at, created_at
		 FROM auth_challenges WHERE token_hash = ? AND purpose = 'mfa_login'`,
		HashToken(in.ChallengeToken)).
		Scan(&challengeID, &chUserID, &attempts, &expiresAt, &consumedAt, &createdAt)
	if errors.Is(err, store.ErrNoRows) {
		return failRollback("", "invalid_challenge")
	}
	if err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	if !consumedAt.IsZero() || int64(expiresAt) <= nowMS || attempts >= MFAChallengeMaxAttempts {
		return failRollback(chUserID, "challenge_invalid")
	}

	userSuffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		userSuffix = " FOR UPDATE"
	}
	rec, err := scanUserRecord(tx.QueryRow(ctx,
		"SELECT "+userSelectColumns+" FROM users WHERE id = ?"+userSuffix, chUserID))
	if errors.Is(err, store.ErrNoRows) {
		return failRollback(chUserID, "user_invalid")
	}
	if err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	if !rec.IsActive || !rec.DeletedAt.IsZero() {
		return failRollback(rec.ID, "user_inactive")
	}
	if rec.PasswordChangedAt > createdAt {
		return failRollback(rec.ID, "password_changed")
	}
	row, err := s.selectTOTPRow(ctx, tx, rec.ID, true)
	if errors.Is(err, store.ErrNoRows) {
		return failRollback(rec.ID, "totp_not_enabled")
	}
	if err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	if row.enabled != 1 {
		return failRollback(rec.ID, "totp_not_enabled")
	}
	secret, appErr := s.decryptTOTPSecret(row.secretEncrypted, rec.ID)
	if appErr != nil {
		return VerifyMFAResult{}, appErr
	}
	defer clear(secret)

	// 非匹配/重放统一通过条件更新原子递增 attempts（TOTP 错误不消耗挑战）。
	countFailedAttempt := func(reason string) (VerifyMFAResult, *core.Error) {
		res, execErr := tx.Exec(ctx,
			`UPDATE auth_challenges SET attempts = attempts + 1
			 WHERE id = ? AND consumed_at IS NULL AND attempts < ? AND expires_at > ?`,
			challengeID, MFAChallengeMaxAttempts, nowMS)
		if execErr != nil {
			_ = tx.Rollback(ctx)
			return VerifyMFAResult{}, errInternal(execErr)
		}
		if affected, _ := res.RowsAffected(); affected != 1 {
			_ = tx.Rollback(ctx)
			if err := s.recordMFAFailed(ctx, rec.ID, "challenge_invalid"); err != nil {
				return VerifyMFAResult{}, errServiceUnavailable(err)
			}
			return VerifyMFAResult{}, core.New(core.CodeUnauthenticated)
		}
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return VerifyMFAResult{}, errInternal(commitErr)
		}
		committed = true
		if err := s.recordMFAFailed(ctx, rec.ID, reason); err != nil {
			return VerifyMFAResult{}, errServiceUnavailable(err)
		}
		return VerifyMFAResult{}, core.New(core.CodeUnauthenticated)
	}

	step, matched := matchTOTPStep(secret, in.TOTPCode, nowMS)
	if !matched {
		return countFailedAttempt("invalid_totp")
	}
	boundary := step * TOTPPeriodMillis
	res, err := tx.Exec(ctx,
		`UPDATE user_totp SET last_used_at = ?, updated_at = ?
		 WHERE user_id = ? AND enabled = 1 AND (last_used_at IS NULL OR last_used_at < ?)`,
		boundary, nowMS, rec.ID, boundary)
	if err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return countFailedAttempt("totp_replayed")
	}
	// 仅在 TOTP 正确且重放检查通过后条件消费挑战（影响 1 行）；并发请求至多一个成功。
	res, err = tx.Exec(ctx,
		`UPDATE auth_challenges SET consumed_at = ?
		 WHERE id = ? AND consumed_at IS NULL AND attempts < ? AND expires_at > ?`,
		nowMS, challengeID, MFAChallengeMaxAttempts, nowMS)
	if err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		_ = tx.Rollback(ctx)
		if err := s.recordMFAFailed(ctx, rec.ID, "challenge_invalid"); err != nil {
			return VerifyMFAResult{}, errServiceUnavailable(err)
		}
		return VerifyMFAResult{}, core.New(core.CodeUnauthenticated)
	}
	session, appErr := s.issueSessionInTx(ctx, tx, rec.ID, settings.SingleSession, true, nowMS, nil)
	if appErr != nil {
		if appErr.Code == core.CodeUnauthenticated {
			return failRollback(rec.ID, "user_inactive")
		}
		return VerifyMFAResult{}, appErr
	}
	if err := tx.Commit(ctx); err != nil {
		return VerifyMFAResult{}, errInternal(err)
	}
	committed = true

	if refreshed, err := s.findUserByIDWith(ctx, s.db, rec.ID); err == nil {
		rec = refreshed
	}
	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionMFAVerified, Outcome: "success", ActorType: "user", ActorID: rec.ID,
		ResourceType: "user", ResourceID: rec.ID,
		Details: map[string]any{"reason": "totp_verified"},
	}); err != nil {
		return VerifyMFAResult{}, errServiceUnavailable(err)
	}
	return VerifyMFAResult{Session: session, User: rec.public()}, nil
}
