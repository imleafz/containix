package crypto

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
)

type fakeRotationBackend struct {
	mu          sync.Mutex
	rows        map[string]map[string]string
	limits      []int
	withRowCall map[string]int
	conflicts   map[string]int
	alwaysConf  bool
	afterRead   func()
	listErr     error
}

func newFakeRotationBackend() *fakeRotationBackend {
	return &fakeRotationBackend{
		rows:        make(map[string]map[string]string),
		withRowCall: make(map[string]int),
		conflicts:   make(map[string]int),
	}
}

func fakeTargetKey(target RotationTarget) string { return target.Table + "." + target.Column }

func (f *fakeRotationBackend) put(target RotationTarget, pk, envelope string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fakeTargetKey(target)
	if f.rows[key] == nil {
		f.rows[key] = make(map[string]string)
	}
	f.rows[key][pk] = envelope
}

func (f *fakeRotationBackend) get(target RotationTarget, pk string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	row, ok := f.rows[fakeTargetKey(target)][pk]
	return row, ok
}

func (f *fakeRotationBackend) ListBatch(ctx context.Context, target RotationTarget, afterPK string, limit int) ([]RotationRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.limits = append(f.limits, limit)
	if f.listErr != nil {
		return nil, f.listErr
	}
	m := f.rows[fakeTargetKey(target)]
	pks := make([]string, 0, len(m))
	for pk := range m {
		if pk > afterPK {
			pks = append(pks, pk)
		}
	}
	sort.Strings(pks)
	if len(pks) > limit {
		pks = pks[:limit]
	}
	out := make([]RotationRow, 0, len(pks))
	for _, pk := range pks {
		out = append(out, RotationRow{PrimaryKey: pk, Envelope: m[pk]})
	}
	return out, nil
}

func (f *fakeRotationBackend) WithRow(ctx context.Context, target RotationTarget, pk string, readOnly bool, fn func(current string, found bool) (string, bool, error)) (RotationRowResult, error) {
	if err := ctx.Err(); err != nil {
		return RotationRowUnchanged, err
	}
	key := fakeTargetKey(target)
	f.mu.Lock()
	f.withRowCall[pk]++
	m := f.rows[key]
	current, exists := "", false
	if m != nil {
		current, exists = m[pk]
	}
	f.mu.Unlock()
	if f.afterRead != nil {
		f.afterRead()
	}
	newEnvelope, write, err := fn(current, exists)
	if err != nil {
		return RotationRowUnchanged, err
	}
	if !write {
		return RotationRowUnchanged, nil
	}
	if readOnly {
		return RotationRowUnchanged, errors.New("fake: write attempted in read-only row")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.alwaysConf || f.conflicts[pk] > 0 {
		if f.conflicts[pk] > 0 {
			f.conflicts[pk]--
		}
		return RotationRowConflict, nil
	}
	m = f.rows[key]
	cur, ok := "", false
	if m != nil {
		cur, ok = m[pk]
	}
	if !exists || !ok || cur != current {
		return RotationRowConflict, nil
	}
	if m == nil {
		m = make(map[string]string)
		f.rows[key] = m
	}
	m[pk] = newEnvelope
	return RotationRowUpdated, nil
}

var rotTestTarget = RotationTarget{Table: "user_totp", Column: "secret_encrypted", PrimaryKey: "user_id"}

func rotationTestSuites(t *testing.T) (oldSuite, rotatedSuite, retiredSuite *Suite, oldID, newID string) {
	t.Helper()
	created := testBaseTime()
	oldKey := testKey("env-old", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(31), created)
	newPrimary := testKey("env-new", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(32), created)
	oldSecondary := testKey("env-old", PurposeEnvelope, AlgAES256GCM, KeyStateSecondary, testMaterial(31), created)
	oldRetired := testKey("env-old", PurposeEnvelope, AlgAES256GCM, KeyStateRetired, nil, created)
	p := testStandardProvider(t)
	var err error
	oldSuite, err = NewCryptoSuite(p, &Keyring{Version: 1, Keys: []Key{oldKey}})
	if err != nil {
		t.Fatal(err)
	}
	rotatedSuite, err = NewCryptoSuite(p, &Keyring{Version: 1, Keys: []Key{newPrimary, oldSecondary}})
	if err != nil {
		t.Fatal(err)
	}
	retiredSuite, err = NewCryptoSuite(p, &Keyring{Version: 1, Keys: []Key{newPrimary, oldRetired}})
	if err != nil {
		t.Fatal(err)
	}
	return oldSuite, rotatedSuite, retiredSuite, "env-old", "env-new"
}

func encryptRow(t *testing.T, suite *Suite, target RotationTarget, pk, plaintext string) (string, string) {
	t.Helper()
	ctx, err := EnvelopeContext(target.Table, target.Column, pk)
	if err != nil {
		t.Fatalf("EnvelopeContext(%s): %v", pk, err)
	}
	env, err := suite.Encrypt([]byte(plaintext), ctx)
	if err != nil {
		t.Fatalf("Encrypt row %s: %v", pk, err)
	}
	return ctx, env
}

func TestRotationBasicSkipAndIdempotent(t *testing.T) {
	oldSuite, rotatedSuite, _, oldID, newID := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	plainA, plainB, plainC := "secret-a", "secret-b", "secret-c"
	ctxA, envA := encryptRow(t, oldSuite, rotTestTarget, "a", plainA)
	ctxB, envB := encryptRow(t, oldSuite, rotTestTarget, "b", plainB)
	ctxC, envC := encryptRow(t, rotatedSuite, rotTestTarget, "c", plainC)
	backend.put(rotTestTarget, "a", envA)
	backend.put(rotTestTarget, "b", envB)
	backend.put(rotTestTarget, "c", envC)

	rotator, err := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	if err != nil {
		t.Fatalf("NewEnvelopeRotator: %v", err)
	}
	report, err := rotator.Rotate(context.Background(), RotateOptions{})
	if err != nil {
		t.Fatalf("Rotate: %v (report=%+v)", err, report)
	}
	if report.Scanned != 3 || report.Rotated != 2 || report.Skipped != 1 || report.Failed != 0 {
		t.Fatalf("report=%+v want Scanned=3 Rotated=2 Skipped=1 Failed=0", report)
	}
	if got := report.RemainingByKey[oldID]; got != 0 {
		t.Fatalf("RemainingByKey[%s]=%d want 0", oldID, got)
	}
	for pk, wantPlain := range map[string]string{"a": plainA, "b": plainB, "c": plainC} {
		stored, _ := backend.get(rotTestTarget, pk)
		env := decodeTestEnvelope(t, stored)
		if env.KeyID != newID {
			t.Fatalf("row %s key_id=%q want %q", pk, env.KeyID, newID)
		}
		rowCtx := map[string]string{"a": ctxA, "b": ctxB, "c": ctxC}[pk]
		got, err := rotatedSuite.Decrypt(stored, rowCtx)
		if err != nil || string(got) != wantPlain {
			t.Fatalf("row %s decrypt = %q, %v", pk, got, err)
		}
	}
	// 跳过行保持不变（不重写）。
	if storedC, _ := backend.get(rotTestTarget, "c"); storedC != envC {
		t.Fatal("already-primary row was rewritten")
	}

	// 再次运行幂等：全部跳过。
	report2, err := rotator.Rotate(context.Background(), RotateOptions{})
	if err != nil {
		t.Fatalf("second Rotate: %v", err)
	}
	if report2.Scanned != 3 || report2.Rotated != 0 || report2.Skipped != 3 || report2.Failed != 0 {
		t.Fatalf("second report=%+v", report2)
	}
}

func TestRotationDryRunNoWrites(t *testing.T) {
	oldSuite, rotatedSuite, _, oldID, _ := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	_, envA := encryptRow(t, oldSuite, rotTestTarget, "a", "secret-a")
	_, envB := encryptRow(t, oldSuite, rotTestTarget, "b", "secret-b")
	_, envC := encryptRow(t, rotatedSuite, rotTestTarget, "c", "secret-c")
	backend.put(rotTestTarget, "a", envA)
	backend.put(rotTestTarget, "b", envB)
	backend.put(rotTestTarget, "c", envC)

	rotator, err := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	if err != nil {
		t.Fatal(err)
	}
	report, err := rotator.Rotate(context.Background(), RotateOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun Rotate: %v", err)
	}
	if report.Scanned != 3 || report.Rotated != 2 || report.Skipped != 1 || report.Failed != 0 {
		t.Fatalf("DryRun report=%+v", report)
	}
	if report.RemainingByKey[oldID] != 2 {
		t.Fatalf("DryRun RemainingByKey[%s]=%d want 2", oldID, report.RemainingByKey[oldID])
	}
	for pk, want := range map[string]string{"a": envA, "b": envB, "c": envC} {
		if got, _ := backend.get(rotTestTarget, pk); got != want {
			t.Fatalf("DryRun modified row %s", pk)
		}
	}
}

func TestRotationFailuresFailFastAndResume(t *testing.T) {
	oldSuite, rotatedSuite, _, oldID, newID := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	backend.put(rotTestTarget, "a", "not-json")
	_, envB := encryptRow(t, oldSuite, rotTestTarget, "b", "secret-b")
	backend.put(rotTestTarget, "b", envB)

	rotator, err := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	if err != nil {
		t.Fatal(err)
	}
	report, err := rotator.Rotate(context.Background(), RotateOptions{})
	if err == nil {
		t.Fatal("expected error when rows fail")
	}
	if report.Scanned != 2 || report.Failed != 1 || report.Rotated != 1 || report.Skipped != 0 {
		t.Fatalf("report=%+v", report)
	}
	// 无法解析信封时不知道 key_id，RemainingByKey 不虚构 key_id 计数。
	if report.RemainingByKey[oldID] != 0 {
		t.Fatalf("RemainingByKey[%s]=%d want 0 for unparseable envelope", oldID, report.RemainingByKey[oldID])
	}
	if !errors.Is(err, ErrEnvelopeInvalid) {
		t.Fatalf("error=%v, want ErrEnvelopeInvalid in chain", err)
	}
	var rotationErr *RotationError
	if !errors.As(err, &rotationErr) {
		t.Fatalf("error type=%T, want *RotationError", err)
	}
	if len(rotationErr.Failures) != 1 || rotationErr.Failures[0].PrimaryKey != "a" ||
		rotationErr.Failures[0].Table != rotTestTarget.Table || rotationErr.Failures[0].Column != rotTestTarget.Column {
		t.Fatalf("failures=%+v", rotationErr.Failures)
	}
	if strings.Contains(rotationErr.Error(), "secret-b") || strings.Contains(rotationErr.Error(), envB) {
		t.Fatalf("RotationError leaked data: %v", rotationErr)
	}
	if storedA, _ := backend.get(rotTestTarget, "a"); storedA != "not-json" {
		t.Fatal("failed row was modified")
	}
	// 好行已重加密。
	if storedB, _ := backend.get(rotTestTarget, "b"); decodeTestEnvelope(t, storedB).KeyID != newID {
		t.Fatal("good row was not rotated")
	}

	// FailFast：坏行在前，遇到即停，不再处理 b。
	backend2 := newFakeRotationBackend()
	backend2.put(rotTestTarget, "a", "not-json")
	_, envB2 := encryptRow(t, oldSuite, rotTestTarget, "b", "secret-b")
	backend2.put(rotTestTarget, "b", envB2)
	rotator2, _ := NewEnvelopeRotator(rotatedSuite, backend2, rotTestTarget)
	report2, err2 := rotator2.Rotate(context.Background(), RotateOptions{FailFast: true})
	if err2 == nil {
		t.Fatal("expected FailFast error")
	}
	if report2.Scanned != 1 || report2.Failed != 1 || report2.Rotated != 0 {
		t.Fatalf("FailFast report=%+v", report2)
	}
	if storedB, _ := backend2.get(rotTestTarget, "b"); storedB != envB2 {
		t.Fatal("FailFast did not stop before row b")
	}
	// 修复坏行后重跑可续（b 被重加密，坏行修正后也重加密）。
	_, fixedA := encryptRow(t, oldSuite, rotTestTarget, "a", "fixed-a")
	backend2.put(rotTestTarget, "a", fixedA)
	report3, err3 := rotator2.Rotate(context.Background(), RotateOptions{FailFast: true})
	if err3 != nil {
		t.Fatalf("resume Rotate: %v", err3)
	}
	if report3.Scanned != 2 || report3.Rotated != 2 || report3.Failed != 0 {
		t.Fatalf("resume report=%+v", report3)
	}
}

func TestRotationFatalErrors(t *testing.T) {
	oldSuite, _, retiredSuite, _, _ := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	_, envA := encryptRow(t, oldSuite, rotTestTarget, "a", "secret-a")
	backend.put(rotTestTarget, "a", envA)

	rotator, err := NewEnvelopeRotator(retiredSuite, backend, rotTestTarget)
	if err != nil {
		t.Fatal(err)
	}
	report, err := rotator.Rotate(context.Background(), RotateOptions{})
	if !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("retired key Rotate error=%v, want ErrKeyRetired", err)
	}
	var rotErr *RotationError
	if !errors.As(err, &rotErr) {
		t.Fatalf("retired key error type=%T, want *RotationError", err)
	}
	if len(rotErr.Failures) != 1 || rotErr.Failures[0].PrimaryKey != "a" ||
		rotErr.Failures[0].Table != rotTestTarget.Table || rotErr.Failures[0].Column != rotTestTarget.Column ||
		!errors.Is(rotErr.Failures[0].Err, ErrKeyRetired) {
		t.Fatalf("retired failures=%+v", rotErr.Failures)
	}
	if !errors.Is(rotErr, ErrKeyRetired) {
		t.Fatalf("RotationError does not unwrap to ErrKeyRetired: %v", rotErr)
	}
	if rotErr.Report.Scanned != 1 || rotErr.Report.Rotated != 0 || rotErr.Report.Failed != 1 {
		t.Fatalf("retired RotationError report=%+v", rotErr.Report)
	}
	if report.Scanned != 1 || report.Rotated != 0 || report.Failed != 1 {
		t.Fatalf("retired report=%+v", report)
	}
	if report.RemainingByKey["env-old"] != 1 {
		t.Fatalf("retired RemainingByKey[env-old]=%d want 1", report.RemainingByKey["env-old"])
	}
	if stored, _ := backend.get(rotTestTarget, "a"); stored != envA {
		t.Fatal("fatal error modified row")
	}

	// 不支持的算法信封视为致命错误，立即返回。
	badAlg := replaceField(envA, `"alg":"aes-256-gcm"`, `"alg":"unknown-aead"`)
	backend.put(rotTestTarget, "a", badAlg)
	_, rotatedSuite, _, _, _ := rotationTestSuites(t)
	rotator2, _ := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	badAlgReport, badAlgErr := rotator2.Rotate(context.Background(), RotateOptions{})
	if !errors.Is(badAlgErr, ErrUnsupportedAlgorithm) {
		t.Fatalf("unsupported algorithm error=%v, want ErrUnsupportedAlgorithm", badAlgErr)
	}
	var badAlgRotErr *RotationError
	if !errors.As(badAlgErr, &badAlgRotErr) {
		t.Fatalf("unsupported algorithm error type=%T, want *RotationError", badAlgErr)
	}
	if len(badAlgRotErr.Failures) != 1 || badAlgRotErr.Failures[0].PrimaryKey != "a" ||
		!errors.Is(badAlgRotErr.Failures[0].Err, ErrUnsupportedAlgorithm) {
		t.Fatalf("unsupported algorithm failures=%+v", badAlgRotErr.Failures)
	}
	if badAlgReport.Scanned != 1 || badAlgReport.Failed != 1 || badAlgReport.Rotated != 0 {
		t.Fatalf("unsupported algorithm report=%+v", badAlgReport)
	}

	// 缺失密钥环。
	noKeyring, err := NewCryptoSuite(testStandardProvider(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	rotator3, _ := NewEnvelopeRotator(noKeyring, backend, rotTestTarget)
	if report, err := rotator3.Rotate(context.Background(), RotateOptions{}); !errors.Is(err, ErrKeyringMissing) || report.Scanned != 0 {
		t.Fatalf("missing keyring Rotate = %+v, %v; want ErrKeyringMissing", report, err)
	}

	// 过期主用密钥。
	expiredKey := testKey("env-exp", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(41), testBaseTime())
	expiredKey.CreatedAt = "2020-01-01T00:00:00Z"
	expiredKey.NotAfter = "2021-01-01T00:00:00Z"
	expiredSuite, err := NewCryptoSuite(testStandardProvider(t), &Keyring{Version: 1, Keys: []Key{expiredKey}})
	if err != nil {
		t.Fatal(err)
	}
	rotator4, _ := NewEnvelopeRotator(expiredSuite, backend, rotTestTarget)
	if report, err := rotator4.Rotate(context.Background(), RotateOptions{}); !errors.Is(err, ErrKeyExpired) || report.Scanned != 0 {
		t.Fatalf("expired key Rotate = %+v, %v; want ErrKeyExpired", report, err)
	}
}

func TestRotationDecryptFailedContinuesAndContextInvalid(t *testing.T) {
	oldSuite, rotatedSuite, _, oldID, _ := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	_, envA := encryptRow(t, oldSuite, rotTestTarget, "a", "secret-a")
	envAStruct := decodeTestEnvelope(t, envA)
	ct, _ := base64.RawURLEncoding.Strict().DecodeString(envAStruct.Ciphertext)
	ct[0] ^= 1
	envAStruct.Ciphertext = base64.RawURLEncoding.EncodeToString(ct)
	backend.put(rotTestTarget, "a", encodeTestEnvelope(t, envAStruct))
	_, envB := encryptRow(t, oldSuite, rotTestTarget, "b", "secret-b")
	backend.put(rotTestTarget, "b", envB)
	// 非法主键字符导致上下文非法，按行失败且不致命。
	_, envBadPK := encryptRow(t, oldSuite, rotTestTarget, "valid", "secret-x")
	backend.put(rotTestTarget, "bad/pk", envBadPK)

	rotator, err := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	if err != nil {
		t.Fatal(err)
	}
	report, err := rotator.Rotate(context.Background(), RotateOptions{})
	if err == nil {
		t.Fatal("expected error for failed rows")
	}
	if report.Scanned != 3 || report.Rotated != 1 || report.Failed != 2 || report.Skipped != 0 {
		t.Fatalf("report=%+v", report)
	}
	if report.RemainingByKey[oldID] != 2 {
		t.Fatalf("RemainingByKey[%s]=%d want 2", oldID, report.RemainingByKey[oldID])
	}
	if !errors.Is(err, ErrDecryptFailed) || !errors.Is(err, ErrContextInvalid) {
		t.Fatalf("error=%v, want ErrDecryptFailed and ErrContextInvalid", err)
	}
}

func TestRotationCASConflictRetryBound(t *testing.T) {
	oldSuite, rotatedSuite, _, oldID, newID := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	_, envA := encryptRow(t, oldSuite, rotTestTarget, "a", "secret-a")
	backend.put(rotTestTarget, "a", envA)
	backend.conflicts["a"] = 2

	rotator, err := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	if err != nil {
		t.Fatal(err)
	}
	report, err := rotator.Rotate(context.Background(), RotateOptions{})
	if err != nil {
		t.Fatalf("Rotate with transient conflicts: %v (report=%+v)", err, report)
	}
	if report.Scanned != 1 || report.Rotated != 1 || report.Failed != 0 || report.Skipped != 0 {
		t.Fatalf("report=%+v", report)
	}
	if backend.withRowCall["a"] != 3 {
		t.Fatalf("WithRow calls=%d want 3 (1 initial + 2 retries)", backend.withRowCall["a"])
	}
	if stored, _ := backend.get(rotTestTarget, "a"); decodeTestEnvelope(t, stored).KeyID != newID {
		t.Fatal("row not rotated after retries")
	}

	// 持续冲突：有限重试（默认 3 次）后计失败，不覆盖旧值。
	backend2 := newFakeRotationBackend()
	backend2.put(rotTestTarget, "a", envA)
	backend2.alwaysConf = true
	rotator2, _ := NewEnvelopeRotator(rotatedSuite, backend2, rotTestTarget)
	report2, err2 := rotator2.Rotate(context.Background(), RotateOptions{})
	if err2 == nil {
		t.Fatal("expected persistent conflict failure")
	}
	if report2.Scanned != 1 || report2.Rotated != 0 || report2.Failed != 1 || report2.Skipped != 0 {
		t.Fatalf("persistent conflict report=%+v", report2)
	}
	if report2.RemainingByKey[oldID] != 1 {
		t.Fatalf("RemainingByKey[%s]=%d want 1", oldID, report2.RemainingByKey[oldID])
	}
	if backend2.withRowCall["a"] != 4 {
		t.Fatalf("persistent conflict WithRow calls=%d want 4 (1 + 3 retries)", backend2.withRowCall["a"])
	}
	if stored, _ := backend2.get(rotTestTarget, "a"); stored != envA {
		t.Fatal("persistent conflict overwrote old row")
	}
}

func TestRotationConcurrentRotatorsCAS(t *testing.T) {
	oldSuite, rotatedSuite, _, _, newID := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	_, envA := encryptRow(t, oldSuite, rotTestTarget, "a", "secret-a")
	backend.put(rotTestTarget, "a", envA)

	// 两个并发 Rotator 同时读取旧信封；一个成功，另一个 CAS 冲突后重读并跳过。
	start := make(chan struct{})
	var stateMu sync.Mutex
	readCount := 0
	closed := false
	backend.afterRead = func() {
		stateMu.Lock()
		readCount++
		count := readCount
		if count == 2 && !closed {
			closed = true
			close(start)
		}
		stateMu.Unlock()
		if count <= 2 {
			<-start
		}
	}
	rotator1, _ := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	rotator2, _ := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	var wg sync.WaitGroup
	reports := make([]RotateReport, 2)
	errs := make([]error, 2)
	for i, r := range []*EnvelopeRotator{rotator1, rotator2} {
		wg.Add(1)
		go func(i int, r *EnvelopeRotator) {
			defer wg.Done()
			reports[i], errs[i] = r.Rotate(context.Background(), RotateOptions{})
		}(i, r)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent rotator %d error=%v", i, err)
		}
	}
	totalRotated := reports[0].Rotated + reports[1].Rotated
	totalSkipped := reports[0].Skipped + reports[1].Skipped
	if totalRotated != 1 || totalSkipped != 1 {
		t.Fatalf("concurrent reports=%+v", reports)
	}
	stored, _ := backend.get(rotTestTarget, "a")
	if decodeTestEnvelope(t, stored).KeyID != newID {
		t.Fatal("row not rotated by concurrent rotators")
	}
	if got, err := rotatedSuite.Decrypt(stored, "containix:v1:user_totp.secret_encrypted:a"); err != nil || string(got) != "secret-a" {
		t.Fatalf("decrypt after concurrent rotation = %q, %v", got, err)
	}
}

func TestRotationBatchLimitsAndTargets(t *testing.T) {
	_, rotatedSuite, _, _, _ := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	rotator, err := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	if err != nil {
		t.Fatal(err)
	}
	report, err := rotator.Rotate(context.Background(), RotateOptions{BatchSize: 0})
	if err != nil || report.Scanned != 0 {
		t.Fatalf("empty rotate = %+v, %v", report, err)
	}
	if len(backend.limits) != 1 || backend.limits[0] != defaultRotationBatchSize {
		t.Fatalf("default batch limits=%v", backend.limits)
	}
	backend.limits = nil
	if _, err := rotator.Rotate(context.Background(), RotateOptions{BatchSize: 5000}); err != nil {
		t.Fatal(err)
	}
	if len(backend.limits) != 1 || backend.limits[0] != maxRotationBatchSize {
		t.Fatalf("capped batch limits=%v", backend.limits)
	}

	// 多批次扫描。
	oldSuite, _, _, _, _ := rotationTestSuites(t)
	backend2 := newFakeRotationBackend()
	for i := 0; i < 5; i++ {
		pk := fmt.Sprintf("pk-%d", i)
		_, env := encryptRow(t, oldSuite, rotTestTarget, pk, "secret-"+pk)
		backend2.put(rotTestTarget, pk, env)
	}
	rotator2, _ := NewEnvelopeRotator(rotatedSuite, backend2, rotTestTarget)
	report2, err := rotator2.Rotate(context.Background(), RotateOptions{BatchSize: 2})
	if err != nil {
		t.Fatalf("batch rotate: %v", err)
	}
	if report2.Scanned != 5 || report2.Rotated != 5 {
		t.Fatalf("batch report=%+v", report2)
	}
	if len(backend2.limits) < 3 {
		t.Fatalf("expected multiple batches, limits=%v", backend2.limits)
	}
	for _, limit := range backend2.limits {
		if limit != 2 {
			t.Fatalf("batch limit=%d want 2 (all=%v)", limit, backend2.limits)
		}
	}

	// 列清单固定映射；只读 stacks.git_auth 不在可写目标中。
	cols := EncryptedColumns()
	if len(cols) != 9 {
		t.Fatalf("EncryptedColumns len=%d want 9", len(cols))
	}
	writable := WritableEncryptedColumns()
	if len(writable) != 8 {
		t.Fatalf("WritableEncryptedColumns len=%d want 8", len(writable))
	}
	for _, target := range writable {
		if target.ReadOnly {
			t.Fatalf("writable list contains read-only target %+v", target)
		}
		if err := ValidateRotationTarget(target); err != nil {
			t.Fatalf("default target %+v invalid: %v", target, err)
		}
	}
	foundStacks := false
	for _, target := range cols {
		if target.Table == "stacks" && target.Column == "git_auth" && target.PrimaryKey == "id" && target.ReadOnly {
			foundStacks = true
		}
	}
	if !foundStacks {
		t.Fatal("stacks.git_auth read-only target missing")
	}
	if !strings.Contains(DescribeEncryptedColumns(), "stacks.git_auth(read-only)") {
		t.Fatalf("describe=%q", DescribeEncryptedColumns())
	}
	if _, err := NewEnvelopeRotator(rotatedSuite, backend, RotationTarget{Table: "stacks", Column: "git_auth", PrimaryKey: "id", ReadOnly: true}); err == nil {
		t.Fatal("read-only target accepted by rotator")
	}
	// stacks.git_auth 按固定表列映射硬拒绝：即使调用方未置 ReadOnly 也不得绕过。
	bypassStacks := RotationTarget{Table: "stacks", Column: "git_auth", PrimaryKey: "id"}
	if !IsReadOnlyEncryptedColumn("stacks", "git_auth") {
		t.Fatal("stacks.git_auth not recognized as read-only column")
	}
	if err := ValidateRotationTarget(bypassStacks); err == nil {
		t.Fatal("stacks.git_auth without ReadOnly accepted by ValidateRotationTarget")
	}
	if _, err := NewEnvelopeRotator(rotatedSuite, backend, bypassStacks); err == nil {
		t.Fatal("stacks.git_auth without ReadOnly accepted by rotator")
	}
	if err := ValidateRotationTarget(RotationTarget{Table: "user_totp", Column: "secret_encrypted", PrimaryKey: "user_id"}); err != nil {
		t.Fatalf("canonical writable target rejected: %v", err)
	}
	if _, err := NewEnvelopeRotator(rotatedSuite, backend, RotationTarget{Table: "Bad;DROP", Column: "col", PrimaryKey: "id"}); err == nil {
		t.Fatal("invalid target accepted")
	}
	if _, err := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget, rotTestTarget); err == nil {
		t.Fatal("duplicate target accepted")
	}
	if _, err := NewEnvelopeRotator(nil, backend); err == nil {
		t.Fatal("nil suite accepted")
	}
	if _, err := NewEnvelopeRotator(rotatedSuite, nil); err == nil {
		t.Fatal("nil backend accepted")
	}
}

func TestRotationErrorFormattingNoSecrets(t *testing.T) {
	oldSuite, rotatedSuite, _, _, _ := rotationTestSuites(t)
	backend := newFakeRotationBackend()
	_, env := encryptRow(t, oldSuite, rotTestTarget, "a", "top-secret-value")
	backend.put(rotTestTarget, "a", "not-json")
	rotator, _ := NewEnvelopeRotator(rotatedSuite, backend, rotTestTarget)
	_, err := rotator.Rotate(context.Background(), RotateOptions{})
	if err == nil {
		t.Fatal("expected error")
	}
	raw, _ := json.Marshal(RotateReport{Scanned: 1, Failed: 1, RemainingByKey: map[string]int64{"env-old": 1}})
	if strings.Contains(string(raw), "top-secret-value") || strings.Contains(string(raw), env) {
		t.Fatal("report leaked secrets")
	}
	if strings.Contains(err.Error(), "top-secret-value") {
		t.Fatal("error leaked plaintext")
	}
	var re *RotationError
	if errors.As(err, &re) {
		for _, f := range re.Failures {
			if strings.Contains(f.Error(), "top-secret-value") {
				t.Fatal("failure leaked plaintext")
			}
		}
	}
}
