package crypto

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var rotationIdentifierPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// RotationTarget 描述一个可重加密的加密列及其稳定主键列。
type RotationTarget struct {
	Table      string
	Column     string
	PrimaryKey string
	// ReadOnly 标记兼容只读列（stacks.git_auth）：仅允许读取解密，禁止轮换写入。
	ReadOnly bool
}

// EncryptedColumns 返回规格 §3.2 固定的全部加密列（含兼容只读 stacks.git_auth）。
func EncryptedColumns() []RotationTarget {
	return []RotationTarget{
		{Table: "user_totp", Column: "secret_encrypted", PrimaryKey: "user_id"},
		{Table: "environments", Column: "kubeconfig_encrypted", PrimaryKey: "id"},
		{Table: "environment_enrollment", Column: "secret_encrypted", PrimaryKey: "env_id"},
		{Table: "identity_providers", Column: "secret_encrypted", PrimaryKey: "id"},
		{Table: "audit_forwarders", Column: "secret_encrypted", PrimaryKey: "id"},
		{Table: "notification_channels", Column: "secret_encrypted", PrimaryKey: "id"},
		{Table: "helm_repos", Column: "secret_encrypted", PrimaryKey: "id"},
		{Table: "oidc_auth_states", Column: "code_verifier_encrypted", PrimaryKey: "id"},
		{Table: "stacks", Column: "git_auth", PrimaryKey: "id", ReadOnly: true},
	}
}

// WritableEncryptedColumns 返回允许轮换写入的加密列（排除只读 stacks.git_auth）。
func WritableEncryptedColumns() []RotationTarget {
	all := EncryptedColumns()
	out := make([]RotationTarget, 0, len(all))
	for _, target := range all {
		if !target.ReadOnly {
			out = append(out, target)
		}
	}
	return out
}

// IsReadOnlyEncryptedColumn 报告 table.column 是否为固定只读加密列
// stacks.git_auth（兼容只读，禁止任何轮换写入）。
func IsReadOnlyEncryptedColumn(table, column string) bool {
	return table == "stacks" && column == "git_auth"
}

// ValidateRotationTarget 校验表/列/主键标识符并拒绝只读列。
// stacks.git_auth 无论调用方是否设置 ReadOnly 都按固定表列映射硬拒绝。
func ValidateRotationTarget(target RotationTarget) error {
	if !rotationIdentifierPattern.MatchString(target.Table) ||
		!rotationIdentifierPattern.MatchString(target.Column) ||
		!rotationIdentifierPattern.MatchString(target.PrimaryKey) {
		return errors.New("crypto: rotation target identifiers must be lowercase snake_case")
	}
	if IsReadOnlyEncryptedColumn(target.Table, target.Column) || target.ReadOnly {
		return fmt.Errorf("crypto: rotation target %s.%s is read-only", target.Table, target.Column)
	}
	return nil
}

// RotationRow 是批量扫描返回的一行主键与当前信封。
type RotationRow struct {
	PrimaryKey string
	Envelope   string
}

// RotationRowResult 描述单行事务处理结果。
type RotationRowResult int

const (
	// RotationRowUnchanged 表示未写入（已是最新或 DryRun/被跳过）。
	RotationRowUnchanged RotationRowResult = iota
	// RotationRowUpdated 表示 CAS 条件更新成功提交。
	RotationRowUpdated
	// RotationRowConflict 表示 CAS 未命中（并发修改），调用方可重新读取重试。
	RotationRowConflict
)

// RotationBackend 是 Rotator 所需的行级存储抽象。
// 实现必须保证 WithRow 在单行事务内读取当前值并执行条件更新
// UPDATE <table> SET <column>=? WHERE <pk>=? AND <column>=?（旧信封做 CAS），
// 且任何错误/冲突均不覆盖旧值。SQL 标识符由 RotationTarget 提供且已校验。
type RotationBackend interface {
	// ListBatch 按主键升序返回 pk > afterPK、列非 NULL 的至多 limit 行。
	ListBatch(ctx context.Context, target RotationTarget, afterPK string, limit int) ([]RotationRow, error)
	// WithRow 在单行事务内读取当前值并调用 fn：
	//   - fn 返回 write=true 时执行 CAS 更新（仅当前值仍等于读取值才更新）；
	//   - readOnly 为 true 时禁止写入（DryRun）；
	//   - CAS 未命中返回 RotationRowConflict 且不提交任何修改。
	WithRow(ctx context.Context, target RotationTarget, pk string, readOnly bool, fn func(current string, found bool) (newEnvelope string, write bool, err error)) (RotationRowResult, error)
}

// RotationFailure 描述单行重加密失败（不含明文、密文或密钥）。
type RotationFailure struct {
	Table      string
	Column     string
	PrimaryKey string
	Err        error
}

func (f RotationFailure) Error() string {
	msg := fmt.Sprintf("%s.%s pk=%s", f.Table, f.Column, f.PrimaryKey)
	if f.Err != nil {
		msg += ": " + f.Err.Error()
	}
	return msg
}

// RotationError 在 Failed>0 或 FailFast 中止时返回；报告只含计数，失败详情不含秘密。
type RotationError struct {
	Report   RotateReport
	Failures []RotationFailure
}

func (e *RotationError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("crypto: rotation failed: failed=%d", e.Report.Failed)
}

// Unwrap 暴露各失败原因以便 errors.Is 分类。
func (e *RotationError) Unwrap() []error {
	if e == nil {
		return nil
	}
	out := make([]error, 0, len(e.Failures))
	for _, f := range e.Failures {
		if f.Err != nil {
			out = append(out, f.Err)
		}
	}
	return out
}

var (
	errRotationConflict    = errors.New("crypto: rotation row conflicts did not settle")
	errRotationRowNotFound = errors.New("crypto: rotation row disappeared")
)

const (
	defaultRotationBatchSize = 100
	maxRotationBatchSize     = 1000
	defaultRotationRetries   = 3
)

// EnvelopeRotator 实现 Rotator：双读单写、按行 CAS 条件更新重加密。
type EnvelopeRotator struct {
	suite   *Suite
	backend RotationBackend
	targets []RotationTarget
	retries int
}

var _ Rotator = (*EnvelopeRotator)(nil)

// NewEnvelopeRotator 构造重加密器；targets 为空时使用 WritableEncryptedColumns()。
func NewEnvelopeRotator(suite *Suite, backend RotationBackend, targets ...RotationTarget) (*EnvelopeRotator, error) {
	if suite == nil {
		return nil, ErrProviderUnavailable
	}
	if backend == nil {
		return nil, errors.New("crypto: rotation backend is required")
	}
	if len(targets) == 0 {
		targets = WritableEncryptedColumns()
	}
	seen := make(map[string]bool, len(targets))
	copied := make([]RotationTarget, 0, len(targets))
	for _, target := range targets {
		if err := ValidateRotationTarget(target); err != nil {
			return nil, err
		}
		key := target.Table + "." + target.Column
		if seen[key] {
			return nil, fmt.Errorf("crypto: duplicate rotation target %s", key)
		}
		seen[key] = true
		copied = append(copied, target)
	}
	return &EnvelopeRotator{
		suite:   suite,
		backend: backend,
		targets: copied,
		retries: defaultRotationRetries,
	}, nil
}

func fatalRotationError(err error) bool {
	return errors.Is(err, ErrKeyringMissing) ||
		errors.Is(err, ErrKeyRetired) ||
		errors.Is(err, ErrUnsupportedAlgorithm) ||
		errors.Is(err, ErrKeyExpired) ||
		errors.Is(err, ErrKeyNotPrimary) ||
		errors.Is(err, ErrProviderUnavailable)
}

func normalizeBatchSize(size int) int {
	if size <= 0 {
		return defaultRotationBatchSize
	}
	if size > maxRotationBatchSize {
		return maxRotationBatchSize
	}
	return size
}

// Rotate 按目标列扫描并重加密历史信封到当前 envelope 主用密钥。
// 每行在单行事务内读取并以旧信封字符串做 CAS 条件更新；冲突有限重试（默认 3 次）。
// DryRun 只统计不写；FailFast 遇首个行错误停止；密钥环缺失/退役/不支持算法等
// 致命错误立即返回且不静默跳过。重复执行幂等，可从上次中断处继续（已完成行跳过）。
func (r *EnvelopeRotator) Rotate(ctx context.Context, opts RotateOptions) (RotateReport, error) {
	report := RotateReport{RemainingByKey: map[string]int64{}}
	if r == nil || r.suite == nil || r.backend == nil {
		return report, ErrProviderUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	primary, err := r.suite.envelopePrimary()
	if err != nil {
		return report, err
	}
	if primary.expired(r.suite.now()) {
		return report, ErrKeyExpired
	}
	batchSize := normalizeBatchSize(opts.BatchSize)
	var failures []RotationFailure

	for _, target := range r.targets {
		after := ""
		for {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			rows, err := r.backend.ListBatch(ctx, target, after, batchSize)
			if err != nil {
				return report, err
			}
			if len(rows) == 0 {
				break
			}
			for _, row := range rows {
				after = row.PrimaryKey
				report.Scanned++
				if err := ctx.Err(); err != nil {
					return report, err
				}
				oldKeyID, rotated, skipped, rowErr := r.rotateRow(ctx, target, row.PrimaryKey, opts)
				if rowErr != nil {
					if errors.Is(rowErr, context.Canceled) || errors.Is(rowErr, context.DeadlineExceeded) {
						return report, rowErr
					}
					report.Failed++
					if oldKeyID != "" {
						report.RemainingByKey[oldKeyID]++
					}
					failures = append(failures, RotationFailure{
						Table:      target.Table,
						Column:     target.Column,
						PrimaryKey: row.PrimaryKey,
						Err:        rowErr,
					})
					if fatalRotationError(rowErr) {
						return report, &RotationError{Report: report, Failures: failures}
					}
					if opts.FailFast {
						return report, &RotationError{Report: report, Failures: failures}
					}
					continue
				}
				if rotated {
					report.Rotated++
					if oldKeyID != "" {
						if _, exists := report.RemainingByKey[oldKeyID]; !exists {
							report.RemainingByKey[oldKeyID] = 0
						}
					}
					if opts.DryRun && oldKeyID != "" {
						// DryRun 未实际写入：旧 key_id 仍留在库中。
						report.RemainingByKey[oldKeyID]++
					}
				}
				if skipped {
					report.Skipped++
				}
			}
		}
	}
	if report.Failed > 0 {
		return report, &RotationError{Report: report, Failures: failures}
	}
	return report, nil
}

// rotateRow 返回 (旧 key_id, 是否已/将重加密, 是否跳过, 错误)。
func (r *EnvelopeRotator) rotateRow(ctx context.Context, target RotationTarget, pk string, opts RotateOptions) (string, bool, bool, error) {
	var lastErr error
	lastKeyID := ""
	attempts := r.retries + 1
	if attempts < 1 {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return lastKeyID, false, false, err
		}
		var action string
		var observedKeyID string
		result, err := r.backend.WithRow(ctx, target, pk, opts.DryRun, func(current string, found bool) (string, bool, error) {
			action = ""
			observedKeyID = ""
			if !found {
				action = "skip"
				return "", false, nil
			}
			needs, keyID, perr := r.suite.needsReencryptWithKey(current)
			if perr != nil {
				action = "fail"
				return "", false, perr
			}
			observedKeyID = keyID
			lastKeyID = keyID
			if !needs {
				action = "skip"
				return "", false, nil
			}
			rowContext, cerr := EnvelopeContext(target.Table, target.Column, pk)
			if cerr != nil {
				action = "fail"
				return "", false, cerr
			}
			plaintext, derr := r.suite.Decrypt(current, rowContext)
			if derr != nil {
				action = "fail"
				return "", false, derr
			}
			newEnvelope, eerr := r.suite.Encrypt(plaintext, rowContext)
			clear(plaintext)
			if eerr != nil {
				action = "fail"
				return "", false, eerr
			}
			action = "rotate"
			if opts.DryRun {
				return "", false, nil
			}
			return newEnvelope, true, nil
		})
		if err != nil {
			return firstNonEmpty(observedKeyID, lastKeyID), false, false, err
		}
		switch result {
		case RotationRowUpdated:
			return firstNonEmpty(observedKeyID, lastKeyID), true, false, nil
		case RotationRowUnchanged:
			switch action {
			case "skip":
				return firstNonEmpty(observedKeyID, lastKeyID), false, true, nil
			case "rotate":
				return firstNonEmpty(observedKeyID, lastKeyID), true, false, nil
			default:
				if action == "fail" {
					return firstNonEmpty(observedKeyID, lastKeyID), false, false, errors.New("crypto: rotation row failed without error")
				}
				return firstNonEmpty(observedKeyID, lastKeyID), false, false, errRotationRowNotFound
			}
		case RotationRowConflict:
			lastErr = errRotationConflict
			continue
		default:
			return firstNonEmpty(observedKeyID, lastKeyID), false, false, errors.New("crypto: unknown rotation row result")
		}
	}
	if lastErr == nil {
		lastErr = errRotationConflict
	}
	return lastKeyID, false, false, lastErr
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func (s *Suite) needsReencryptWithKey(envelope string) (bool, string, error) {
	parsed, err := parseEnvelope(envelope)
	if err != nil {
		return false, "", err
	}
	primary, err := s.envelopePrimary()
	if err != nil {
		return false, parsed.env.KeyID, err
	}
	return parsed.env.KeyID != primary.id || parsed.env.Alg != primary.alg, parsed.env.KeyID, nil
}

// DescribeEncryptedColumns 返回可读的列清单摘要（仅元数据，不含秘密）。
func DescribeEncryptedColumns() string {
	all := EncryptedColumns()
	parts := make([]string, 0, len(all))
	for _, target := range all {
		suffix := ""
		if target.ReadOnly {
			suffix = "(read-only)"
		}
		parts = append(parts, target.Table+"."+target.Column+suffix)
	}
	return strings.Join(parts, ", ")
}
