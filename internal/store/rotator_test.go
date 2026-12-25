package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/crypto"
)

func storeTestMaterial(seed byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = seed + byte(i)
	}
	return out
}

type storeRotationEnvironment struct {
	oldSuite     *crypto.Suite
	rotatedSuite *crypto.Suite
	retiredSuite *crypto.Suite
	oldKeyID     string
	newKeyID     string
}

func newStoreRotationEnvironment(t *testing.T) storeRotationEnvironment {
	t.Helper()
	provider, err := crypto.NewDefaultProvider()
	if err != nil {
		t.Fatalf("NewDefaultProvider: %v", err)
	}
	created := "2026-01-01T00:00:00Z"
	material := func(seed byte) string {
		return base64.RawURLEncoding.EncodeToString(storeTestMaterial(seed))
	}
	oldKey := crypto.Key{ID: "env-old", Purpose: crypto.PurposeEnvelope, Alg: crypto.AlgAES256GCM, State: crypto.KeyStatePrimary, Material: material(31), CreatedAt: created}
	oldSecondary := crypto.Key{ID: "env-old", Purpose: crypto.PurposeEnvelope, Alg: crypto.AlgAES256GCM, State: crypto.KeyStateSecondary, Material: material(31), CreatedAt: created}
	oldRetired := crypto.Key{ID: "env-old", Purpose: crypto.PurposeEnvelope, Alg: crypto.AlgAES256GCM, State: crypto.KeyStateRetired, CreatedAt: created}
	newPrimary := crypto.Key{ID: "env-new", Purpose: crypto.PurposeEnvelope, Alg: crypto.AlgAES256GCM, State: crypto.KeyStatePrimary, Material: material(32), CreatedAt: created}

	build := func(keys ...crypto.Key) *crypto.Suite {
		suite, err := crypto.NewCryptoSuite(provider, &crypto.Keyring{Version: 1, Keys: keys})
		if err != nil {
			t.Fatalf("NewCryptoSuite: %v", err)
		}
		return suite
	}
	return storeRotationEnvironment{
		oldSuite:     build(oldKey),
		rotatedSuite: build(newPrimary, oldSecondary),
		retiredSuite: build(newPrimary, oldRetired),
		oldKeyID:     "env-old",
		newKeyID:     "env-new",
	}
}

type seededRotationRow struct {
	table     string
	column    string
	pkColumn  string
	pk        string
	plaintext string
	context   string
	envelope  string
}

func encryptSeedRow(t *testing.T, suite *crypto.Suite, table, column, pkColumn, pk, plaintext string) seededRotationRow {
	t.Helper()
	ctx, err := crypto.EnvelopeContext(table, column, pk)
	if err != nil {
		t.Fatalf("EnvelopeContext(%s.%s,%s): %v", table, column, pk, err)
	}
	env, err := suite.Encrypt([]byte(plaintext), ctx)
	if err != nil {
		t.Fatalf("Encrypt seed row %s.%s/%s: %v", table, column, pk, err)
	}
	return seededRotationRow{table: table, column: column, pkColumn: pkColumn, pk: pk, plaintext: plaintext, context: ctx, envelope: env}
}

func seedRotationRows(t *testing.T, s *Store, env storeRotationEnvironment) []seededRotationRow {
	t.Helper()
	ctx := context.Background()
	if err := s.Initialize(ctx); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.Exec(ctx, query, args...); err != nil {
			t.Fatalf("seed exec %q: %v", query, err)
		}
	}
	exec(`INSERT INTO users (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)`, "user-1", "user1@example.com", int64(1), int64(1))
	exec(`INSERT INTO users (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)`, "user-2", "user2@example.com", int64(1), int64(1))
	exec(`INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`, "env-1", "Prod", "agent", int64(1), int64(1))
	exec(`INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`, "env-2", "Null kubeconfig", "agent", int64(1), int64(1))
	exec(`INSERT INTO identity_providers (id, kind, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`, "idp-1", "oidc", "OIDC", int64(1), int64(1))

	var rows []seededRotationRow
	add := func(row seededRotationRow, insert string, args ...any) {
		t.Helper()
		if _, err := s.Exec(ctx, insert, args...); err != nil {
			t.Fatalf("insert row %s.%s/%s: %v", row.table, row.column, row.pk, err)
		}
		rows = append(rows, row)
	}

	r := encryptSeedRow(t, env.oldSuite, "user_totp", "secret_encrypted", "user_id", "user-1", "totp-secret-1")
	add(r, `INSERT INTO user_totp (user_id, secret_encrypted, created_at, updated_at) VALUES (?, ?, ?, ?)`, "user-1", r.envelope, int64(1), int64(1))
	r = encryptSeedRow(t, env.oldSuite, "user_totp", "secret_encrypted", "user_id", "user-2", "totp-secret-2")
	add(r, `INSERT INTO user_totp (user_id, secret_encrypted, created_at, updated_at) VALUES (?, ?, ?, ?)`, "user-2", r.envelope, int64(1), int64(1))

	r = encryptSeedRow(t, env.oldSuite, "environments", "kubeconfig_encrypted", "id", "env-1", "kubeconfig-yaml")
	add(r, `UPDATE environments SET kubeconfig_encrypted = ? WHERE id = ?`, r.envelope, "env-1")

	r = encryptSeedRow(t, env.oldSuite, "environment_enrollment", "secret_encrypted", "env_id", "env-1", "join-secret")
	add(r, `INSERT INTO environment_enrollment (env_id, secret_encrypted, created_at, updated_at) VALUES (?, ?, ?, ?)`, "env-1", r.envelope, int64(1), int64(1))

	r = encryptSeedRow(t, env.oldSuite, "identity_providers", "secret_encrypted", "id", "idp-1", "provider-secret")
	add(r, `UPDATE identity_providers SET secret_encrypted = ? WHERE id = ?`, r.envelope, "idp-1")

	r = encryptSeedRow(t, env.oldSuite, "audit_forwarders", "secret_encrypted", "id", "fwd-1", "forwarder-secret")
	add(r, `INSERT INTO audit_forwarders (id, name, kind, secret_encrypted, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`, "fwd-1", "Webhook", "webhook", r.envelope, int64(1), int64(1))

	r = encryptSeedRow(t, env.oldSuite, "notification_channels", "secret_encrypted", "id", "chan-1", "channel-secret")
	add(r, `INSERT INTO notification_channels (id, name, kind, secret_encrypted, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`, "chan-1", "Webhook", "webhook", r.envelope, int64(1), int64(1))

	r = encryptSeedRow(t, env.oldSuite, "helm_repos", "secret_encrypted", "id", "helm-1", "helm-secret")
	add(r, `INSERT INTO helm_repos (id, env_id, name, url, secret_encrypted, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, "helm-1", "env-2", "Charts", "https://charts.example.invalid", r.envelope, int64(1), int64(1))

	r = encryptSeedRow(t, env.oldSuite, "oidc_auth_states", "code_verifier_encrypted", "id", "oidc-1", "pkce-verifier")
	add(r, `INSERT INTO oidc_auth_states (id, provider_id, state_hash, nonce, code_verifier_encrypted, redirect_uri, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, "oidc-1", "idp-1", "state-hash-1", "nonce-1", r.envelope, "https://example.invalid/cb", int64(999), int64(1))

	// 兼容只读列 stacks.git_auth：只允许解密，不进入默认轮换目标。
	stackRow := encryptSeedRow(t, env.oldSuite, "stacks", "git_auth", "id", "stack-1", "git-auth-secret")
	exec(`INSERT INTO stacks (id, env_id, name, project_name, git_auth, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, "stack-1", "env-1", "Stack", "stack", stackRow.envelope, int64(1), int64(1))
	return rows
}

func readRotationCell(t *testing.T, s *Store, row seededRotationRow) string {
	t.Helper()
	var value string
	query := "SELECT " + row.column + " FROM " + row.table + " WHERE " + row.pkColumn + " = ?"
	if err := s.QueryRow(context.Background(), query, row.pk).Scan(&value); err != nil {
		t.Fatalf("read %s.%s/%s: %v", row.table, row.column, row.pk, err)
	}
	return value
}

func writeRotationCell(t *testing.T, s *Store, row seededRotationRow, value string) {
	t.Helper()
	query := "UPDATE " + row.table + " SET " + row.column + " = ? WHERE " + row.pkColumn + " = ?"
	if _, err := s.Exec(context.Background(), query, value, row.pk); err != nil {
		t.Fatalf("write %s.%s/%s: %v", row.table, row.column, row.pk, err)
	}
}

func assertRotationRowDecrypted(t *testing.T, s *Store, suite *crypto.Suite, row seededRotationRow, wantKeyID string) {
	t.Helper()
	cell := readRotationCell(t, s, row)
	var env crypto.Envelope
	if err := json.Unmarshal([]byte(cell), &env); err != nil {
		t.Fatalf("unmarshal %s.%s/%s envelope: %v", row.table, row.column, row.pk, err)
	}
	if wantKeyID != "" && env.KeyID != wantKeyID {
		t.Fatalf("%s.%s/%s key_id=%q want %q", row.table, row.column, row.pk, env.KeyID, wantKeyID)
	}
	plaintext, err := suite.Decrypt(cell, row.context)
	if err != nil {
		t.Fatalf("decrypt %s.%s/%s: %v", row.table, row.column, row.pk, err)
	}
	if string(plaintext) != row.plaintext {
		t.Fatalf("decrypt %s.%s/%s = %q want %q", row.table, row.column, row.pk, plaintext, row.plaintext)
	}
}

func TestStoreRotationAllTargetsAndIdempotent(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		env := newStoreRotationEnvironment(t)
		rows := seedRotationRows(t, s, env)
		if len(rows) != 9 {
			t.Fatalf("seeded rows=%d want 9", len(rows))
		}
		rotator, err := NewRotator(s, env.rotatedSuite)
		if err != nil {
			t.Fatalf("NewRotator: %v", err)
		}
		report, err := rotator.Rotate(context.Background(), crypto.RotateOptions{BatchSize: 4})
		if err != nil {
			t.Fatalf("Rotate: %v (report=%+v)", err, report)
		}
		if report.Scanned != 9 || report.Rotated != 9 || report.Skipped != 0 || report.Failed != 0 {
			t.Fatalf("report=%+v want Scanned=9 Rotated=9 Skipped=0 Failed=0", report)
		}
		if report.RemainingByKey[env.oldKeyID] != 0 {
			t.Fatalf("RemainingByKey[%s]=%d want 0", env.oldKeyID, report.RemainingByKey[env.oldKeyID])
		}
		for _, row := range rows {
			assertRotationRowDecrypted(t, s, env.rotatedSuite, row, env.newKeyID)
		}

		// 兼容只读 stacks.git_auth 不被重写，仍可用旧 secondary 解密。
		var stackCell string
		if err := s.QueryRow(context.Background(), "SELECT git_auth FROM stacks WHERE id = ?", "stack-1").Scan(&stackCell); err != nil {
			t.Fatalf("read stacks.git_auth: %v", err)
		}
		var stackEnv crypto.Envelope
		if err := json.Unmarshal([]byte(stackCell), &stackEnv); err != nil {
			t.Fatal(err)
		}
		if stackEnv.KeyID != env.oldKeyID {
			t.Fatalf("stacks.git_auth key_id=%q want old %q", stackEnv.KeyID, env.oldKeyID)
		}
		gotStack, err := env.rotatedSuite.Decrypt(stackCell, "containix:v1:stacks.git_auth:stack-1")
		if err != nil || string(gotStack) != "git-auth-secret" {
			t.Fatalf("decrypt stacks.git_auth = %q, %v", gotStack, err)
		}
		// NULL 加密列不扫描/不改写。
		var nullKube sql.NullString
		if err := s.QueryRow(context.Background(), "SELECT kubeconfig_encrypted FROM environments WHERE id = ?", "env-2").Scan(&nullKube); err != nil {
			t.Fatal(err)
		}
		if nullKube.Valid {
			t.Fatal("NULL kubeconfig column became non-NULL")
		}

		// 再次运行幂等。
		report2, err := rotator.Rotate(context.Background(), crypto.RotateOptions{BatchSize: 4})
		if err != nil {
			t.Fatalf("second Rotate: %v", err)
		}
		if report2.Scanned != 9 || report2.Rotated != 0 || report2.Skipped != 9 || report2.Failed != 0 {
			t.Fatalf("second report=%+v", report2)
		}
		if err := s.VerifySchema(context.Background()); err != nil {
			t.Fatalf("schema changed after rotation: %v", err)
		}
	})
}

func TestStoreRotationDryRun(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		env := newStoreRotationEnvironment(t)
		rows := seedRotationRows(t, s, env)
		original := make(map[string]string, len(rows))
		for _, row := range rows {
			original[row.table+"."+row.column+"/"+row.pk] = readRotationCell(t, s, row)
		}
		rotator, err := NewRotator(s, env.rotatedSuite)
		if err != nil {
			t.Fatal(err)
		}
		report, err := rotator.Rotate(context.Background(), crypto.RotateOptions{DryRun: true, BatchSize: 3})
		if err != nil {
			t.Fatalf("DryRun rotate: %v (report=%+v)", err, report)
		}
		if report.Scanned != int64(len(rows)) || report.Rotated != int64(len(rows)) || report.Skipped != 0 || report.Failed != 0 {
			t.Fatalf("DryRun report=%+v", report)
		}
		if report.RemainingByKey[env.oldKeyID] != int64(len(rows)) {
			t.Fatalf("DryRun RemainingByKey[%s]=%d want %d", env.oldKeyID, report.RemainingByKey[env.oldKeyID], len(rows))
		}
		for _, row := range rows {
			key := row.table + "." + row.column + "/" + row.pk
			if got := readRotationCell(t, s, row); got != original[key] {
				t.Fatalf("DryRun modified row %s", key)
			}
		}
		// 随后真实执行可完成。
		report2, err := rotator.Rotate(context.Background(), crypto.RotateOptions{BatchSize: 3})
		if err != nil || report2.Rotated != int64(len(rows)) {
			t.Fatalf("real rotate after DryRun = %+v, %v", report2, err)
		}
	})
}

func TestStoreRotationFailFastAndResume(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		env := newStoreRotationEnvironment(t)
		rows := seedRotationRows(t, s, env)
		bad := rows[0] // user_totp user-1
		writeRotationCell(t, s, bad, "not-json")
		second := rows[1] // user_totp user-2
		secondBefore := readRotationCell(t, s, second)
		helmBefore := readRotationCell(t, s, rows[6])

		rotator, err := NewRotator(s, env.rotatedSuite)
		if err != nil {
			t.Fatal(err)
		}
		report, err := rotator.Rotate(context.Background(), crypto.RotateOptions{FailFast: true})
		if err == nil {
			t.Fatal("expected FailFast error")
		}
		if !errors.Is(err, crypto.ErrEnvelopeInvalid) {
			t.Fatalf("error=%v, want ErrEnvelopeInvalid", err)
		}
		var rotationErr *crypto.RotationError
		if !errors.As(err, &rotationErr) || len(rotationErr.Failures) != 1 {
			t.Fatalf("error=%v, want RotationError with 1 failure", err)
		}
		if report.Scanned != 1 || report.Failed != 1 || report.Rotated != 0 || report.Skipped != 0 {
			t.Fatalf("FailFast report=%+v", report)
		}
		if got := readRotationCell(t, s, bad); got != "not-json" {
			t.Fatalf("bad row changed to %q", got)
		}
		if got := readRotationCell(t, s, second); got != secondBefore {
			t.Fatal("FailFast processed row after failure")
		}
		if got := readRotationCell(t, s, rows[6]); got != helmBefore {
			t.Fatal("FailFast processed later table")
		}

		// 修复坏行后重跑：从断点继续（所有行均重加密）。
		fixed := encryptSeedRow(t, env.oldSuite, bad.table, bad.column, bad.pkColumn, bad.pk, bad.plaintext)
		writeRotationCell(t, s, bad, fixed.envelope)
		report2, err := rotator.Rotate(context.Background(), crypto.RotateOptions{FailFast: true})
		if err != nil {
			t.Fatalf("resume rotate: %v", err)
		}
		if report2.Scanned != int64(len(rows)) || report2.Rotated != int64(len(rows)) || report2.Failed != 0 {
			t.Fatalf("resume report=%+v", report2)
		}
		for _, row := range rows {
			assertRotationRowDecrypted(t, s, env.rotatedSuite, row, env.newKeyID)
		}
	})
}

func TestStoreRotationFailureContinues(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		env := newStoreRotationEnvironment(t)
		rows := seedRotationRows(t, s, env)
		tampered := rows[6] // helm_repos helm-1
		var envObj crypto.Envelope
		if err := json.Unmarshal([]byte(tampered.envelope), &envObj); err != nil {
			t.Fatal(err)
		}
		ct, err := base64.RawURLEncoding.DecodeString(envObj.Ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		ct[0] ^= 0x7f
		envObj.Ciphertext = base64.RawURLEncoding.EncodeToString(ct)
		rawTampered, err := json.Marshal(envObj)
		if err != nil {
			t.Fatal(err)
		}
		writeRotationCell(t, s, tampered, string(rawTampered))

		rotator, err := NewRotator(s, env.rotatedSuite)
		if err != nil {
			t.Fatal(err)
		}
		report, err := rotator.Rotate(context.Background(), crypto.RotateOptions{})
		if err == nil {
			t.Fatal("expected failure error")
		}
		if !errors.Is(err, crypto.ErrDecryptFailed) {
			t.Fatalf("error=%v, want ErrDecryptFailed", err)
		}
		if report.Scanned != int64(len(rows)) || report.Failed != 1 || report.Rotated != int64(len(rows)-1) || report.Skipped != 0 {
			t.Fatalf("report=%+v", report)
		}
		if report.RemainingByKey[env.oldKeyID] != 1 {
			t.Fatalf("RemainingByKey[%s]=%d want 1", env.oldKeyID, report.RemainingByKey[env.oldKeyID])
		}
		if got := readRotationCell(t, s, tampered); got != string(rawTampered) {
			t.Fatal("failed row was modified")
		}
		for i, row := range rows {
			if i == 6 {
				continue
			}
			assertRotationRowDecrypted(t, s, env.rotatedSuite, row, env.newKeyID)
		}
	})
}

func TestStoreRotationKeyringFailClosed(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		env := newStoreRotationEnvironment(t)
		rows := seedRotationRows(t, s, env)
		before := make(map[string]string, len(rows))
		for _, row := range rows {
			before[row.table+"."+row.column+"/"+row.pk] = readRotationCell(t, s, row)
		}

		// 旧密钥 retired：致命错误，不静默跳过，不修改任何行。
		retiredRotator, err := NewRotator(s, env.retiredSuite)
		if err != nil {
			t.Fatal(err)
		}
		report, err := retiredRotator.Rotate(context.Background(), crypto.RotateOptions{})
		if !errors.Is(err, crypto.ErrKeyRetired) {
			t.Fatalf("retired rotate error=%v, want ErrKeyRetired", err)
		}
		var retiredRotErr *crypto.RotationError
		if !errors.As(err, &retiredRotErr) {
			t.Fatalf("retired rotate error type=%T, want *crypto.RotationError", err)
		}
		if len(retiredRotErr.Failures) != 1 || retiredRotErr.Failures[0].PrimaryKey != "user-1" ||
			!errors.Is(retiredRotErr.Failures[0].Err, crypto.ErrKeyRetired) {
			t.Fatalf("retired rotate failures=%+v", retiredRotErr.Failures)
		}
		if report.Scanned != 1 || report.Rotated != 0 || report.Failed != 1 {
			t.Fatalf("retired report=%+v", report)
		}
		if report.RemainingByKey[env.oldKeyID] != 1 {
			t.Fatalf("retired RemainingByKey[%s]=%d want 1", env.oldKeyID, report.RemainingByKey[env.oldKeyID])
		}
		for _, row := range rows {
			key := row.table + "." + row.column + "/" + row.pk
			if got := readRotationCell(t, s, row); got != before[key] {
				t.Fatalf("fatal rotation modified row %s", key)
			}
		}

		// 缺少密钥环 / 过期主用密钥在扫描前失败。
		provider, err := crypto.NewDefaultProvider()
		if err != nil {
			t.Fatal(err)
		}
		noKeyring, err := crypto.NewCryptoSuite(provider, nil)
		if err != nil {
			t.Fatal(err)
		}
		rotator, _ := NewRotator(s, noKeyring)
		if report, err := rotator.Rotate(context.Background(), crypto.RotateOptions{}); !errors.Is(err, crypto.ErrKeyringMissing) || report.Scanned != 0 {
			t.Fatalf("missing keyring = %+v, %v; want ErrKeyringMissing", report, err)
		}
		expiredKey := crypto.Key{
			ID: "env-exp", Purpose: crypto.PurposeEnvelope, Alg: crypto.AlgAES256GCM, State: crypto.KeyStatePrimary,
			Material:  base64.RawURLEncoding.EncodeToString(storeTestMaterial(44)),
			CreatedAt: "2020-01-01T00:00:00Z", NotAfter: "2021-01-01T00:00:00Z",
		}
		expiredSuite, err := crypto.NewCryptoSuite(provider, &crypto.Keyring{Version: 1, Keys: []crypto.Key{expiredKey}})
		if err != nil {
			t.Fatal(err)
		}
		expiredRotator, _ := NewRotator(s, expiredSuite)
		if report, err := expiredRotator.Rotate(context.Background(), crypto.RotateOptions{}); !errors.Is(err, crypto.ErrKeyExpired) || report.Scanned != 0 {
			t.Fatalf("expired primary = %+v, %v; want ErrKeyExpired", report, err)
		}

		// 旧信封使用不支持的算法：致命错误，不扫描跳过。
		first := rows[0]
		var envObj crypto.Envelope
		if err := json.Unmarshal([]byte(first.envelope), &envObj); err != nil {
			t.Fatal(err)
		}
		envObj.Alg = "unknown-aead"
		rawUnsupported, _ := json.Marshal(envObj)
		writeRotationCell(t, s, first, string(rawUnsupported))
		rotator2, _ := NewRotator(s, env.rotatedSuite)
		if _, err := rotator2.Rotate(context.Background(), crypto.RotateOptions{}); !errors.Is(err, crypto.ErrUnsupportedAlgorithm) {
			t.Fatalf("unsupported alg rotate error=%v, want ErrUnsupportedAlgorithm", err)
		}
	})
}

func TestStoreRotationConcurrentRotators(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		env := newStoreRotationEnvironment(t)
		rows := seedRotationRows(t, s, env)
		rotator1, err := NewRotator(s, env.rotatedSuite)
		if err != nil {
			t.Fatal(err)
		}
		rotator2, err := NewRotator(s, env.rotatedSuite)
		if err != nil {
			t.Fatal(err)
		}
		reports := make([]crypto.RotateReport, 2)
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i, r := range []*crypto.EnvelopeRotator{rotator1, rotator2} {
			wg.Add(1)
			go func(i int, r *crypto.EnvelopeRotator) {
				defer wg.Done()
				reports[i], errs[i] = r.Rotate(context.Background(), crypto.RotateOptions{BatchSize: 2})
			}(i, r)
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("concurrent rotator %d error=%v (reports=%+v)", i, err, reports)
			}
		}
		var totalRotated, totalSkipped, totalFailed int64
		for _, report := range reports {
			if report.Scanned != int64(len(rows)) {
				t.Fatalf("concurrent report=%+v want Scanned=%d", report, len(rows))
			}
			totalRotated += report.Rotated
			totalSkipped += report.Skipped
			totalFailed += report.Failed
		}
		if totalRotated != int64(len(rows)) || totalSkipped != int64(len(rows)) || totalFailed != 0 {
			t.Fatalf("concurrent totals rotated=%d skipped=%d failed=%d reports=%+v", totalRotated, totalSkipped, totalFailed, reports)
		}
		for _, row := range rows {
			assertRotationRowDecrypted(t, s, env.rotatedSuite, row, env.newKeyID)
		}
	})
}

func TestStoreRotationBackendDirect(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		env := newStoreRotationEnvironment(t)
		rows := seedRotationRows(t, s, env)
		backend := NewStoreRotationBackend(s)
		userTarget := crypto.RotationTarget{Table: "user_totp", Column: "secret_encrypted", PrimaryKey: "user_id"}
		ctx := context.Background()

		batch, err := backend.ListBatch(ctx, userTarget, "", 1)
		if err != nil || len(batch) != 1 || batch[0].PrimaryKey != "user-1" {
			t.Fatalf("ListBatch first = %+v, %v", batch, err)
		}
		batch, err = backend.ListBatch(ctx, userTarget, "user-1", 10)
		if err != nil || len(batch) != 1 || batch[0].PrimaryKey != "user-2" {
			t.Fatalf("ListBatch next = %+v, %v", batch, err)
		}
		batch, err = backend.ListBatch(ctx, userTarget, "user-2", 10)
		if err != nil || len(batch) != 0 {
			t.Fatalf("ListBatch end = %+v, %v", batch, err)
		}
		envTarget := crypto.RotationTarget{Table: "environments", Column: "kubeconfig_encrypted", PrimaryKey: "id"}
		batch, err = backend.ListBatch(ctx, envTarget, "", 10)
		if err != nil || len(batch) != 1 || batch[0].PrimaryKey != "env-1" {
			t.Fatalf("ListBatch environments = %+v, %v", batch, err)
		}
		if _, err := backend.ListBatch(ctx, userTarget, "", 0); err == nil {
			t.Fatal("ListBatch limit 0 accepted")
		}
		if _, err := backend.ListBatch(ctx, crypto.RotationTarget{Table: "Bad;DROP", Column: "c", PrimaryKey: "id"}, "", 1); err == nil {
			t.Fatal("invalid target accepted")
		}
		stacksTarget := crypto.RotationTarget{Table: "stacks", Column: "git_auth", PrimaryKey: "id"}
		if _, err := backend.ListBatch(ctx, stacksTarget, "", 10); err == nil {
			t.Fatal("stacks.git_auth accepted by backend ListBatch")
		}
		if _, err := backend.WithRow(ctx, stacksTarget, "stack-1", false, func(current string, found bool) (string, bool, error) {
			return current, false, nil
		}); err == nil {
			t.Fatal("stacks.git_auth accepted by backend WithRow")
		}
		if _, err := backend.ListBatch(ctx, crypto.RotationTarget{Table: "user_totp", Column: "secret_encrypted", PrimaryKey: "user_id", ReadOnly: true}, "", 10); err == nil {
			t.Fatal("ReadOnly target accepted by backend ListBatch")
		}

		first := rows[0]
		newRow := encryptSeedRow(t, env.rotatedSuite, first.table, first.column, first.pkColumn, first.pk, first.plaintext)
		result, err := backend.WithRow(ctx, userTarget, first.pk, false, func(current string, found bool) (string, bool, error) {
			if !found || current != first.envelope {
				t.Fatalf("WithRow callback current mismatch found=%v", found)
			}
			return newRow.envelope, true, nil
		})
		if err != nil || result != crypto.RotationRowUpdated {
			t.Fatalf("WithRow update result=%v err=%v", result, err)
		}
		if got := readRotationCell(t, s, first); got != newRow.envelope {
			t.Fatal("WithRow did not persist new envelope")
		}

		// 只读模式：write=false 成功且不修改。
		result, err = backend.WithRow(ctx, userTarget, first.pk, true, func(current string, found bool) (string, bool, error) {
			return "", false, nil
		})
		if err != nil || result != crypto.RotationRowUnchanged {
			t.Fatalf("read-only WithRow result=%v err=%v", result, err)
		}
		if got := readRotationCell(t, s, first); got != newRow.envelope {
			t.Fatal("read-only WithRow modified row")
		}
		// 只读模式禁止写入。
		if _, err := backend.WithRow(ctx, userTarget, first.pk, true, func(current string, found bool) (string, bool, error) {
			return newRow.envelope, true, nil
		}); err == nil {
			t.Fatal("read-only WithRow allowed write")
		}
		// 回调错误不修改数据。
		callbackErr := errors.New("callback failure")
		if _, err := backend.WithRow(ctx, userTarget, first.pk, false, func(current string, found bool) (string, bool, error) {
			return newRow.envelope, true, callbackErr
		}); !errors.Is(err, callbackErr) {
			t.Fatalf("WithRow callback error=%v", err)
		}
		if got := readRotationCell(t, s, first); got != newRow.envelope {
			t.Fatal("WithRow callback error modified row")
		}
		// 缺失行：found=false，write=false 跳过；write=true 报错。
		result, err = backend.WithRow(ctx, userTarget, "missing", false, func(current string, found bool) (string, bool, error) {
			if found {
				t.Fatal("missing row reported found")
			}
			return "", false, nil
		})
		if err != nil || result != crypto.RotationRowUnchanged {
			t.Fatalf("missing row result=%v err=%v", result, err)
		}
		if _, err := backend.WithRow(ctx, userTarget, "missing", false, func(current string, found bool) (string, bool, error) {
			return newRow.envelope, true, nil
		}); err == nil {
			t.Fatal("missing row write unexpectedly succeeded")
		}
		if _, err := (*StoreRotationBackend)(nil).ListBatch(ctx, userTarget, "", 1); err == nil {
			t.Fatal("nil backend ListBatch succeeded")
		}
		if _, err := NewRotator(nil, env.rotatedSuite); err == nil {
			t.Fatal("nil db accepted by NewRotator")
		}
	})
}
