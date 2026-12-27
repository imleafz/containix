package identity_test

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	auditpkg "github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type auditRecorder struct {
	mu     sync.Mutex
	events []identity.AuditEvent
}

func (a *auditRecorder) Record(_ context.Context, event identity.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	details := make(map[string]any, len(event.Details))
	for k, v := range event.Details {
		details[k] = v
	}
	event.Details = details
	a.events = append(a.events, event)
	return nil
}

func (a *auditRecorder) snapshot() []identity.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]identity.AuditEvent(nil), a.events...)
}

func (a *auditRecorder) reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = nil
}

// fakeHasher 是快速、确定性的口令哈希替身；仅在测试中替代 Argon2id 计算以控制时序与并发，
// 真实 Argon2id 参数/格式/验证由 internal/crypto 测试与真实接线测试覆盖。
type fakeHasher struct {
	mu                sync.Mutex
	hashCalls         int
	hashSeq           int
	hashes            []string
	verifyCalls       []string
	active            int
	maxActive         int
	delay             time.Duration
	needsRehash       bool
	failHash          error
	failVerify        error
	verifyGateEntered chan struct{}
	verifyGateRelease chan struct{}
}

func newFakeHasher() *fakeHasher { return &fakeHasher{} }

func (h *fakeHasher) ID() string { return crypto.AlgArgon2id }

func (h *fakeHasher) reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hashCalls = 0
	h.verifyCalls = nil
	h.active = 0
	h.maxActive = 0
}

func (h *fakeHasher) dummy() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.hashes) == 0 {
		return ""
	}
	return h.hashes[0]
}

func (h *fakeHasher) verifyCallList() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.verifyCalls...)
}

func (h *fakeHasher) maxConcurrent() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.maxActive
}

func (h *fakeHasher) hashCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hashCalls
}

func (h *fakeHasher) activeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.active
}

// armVerifyGate 让下一次口令验证在得出验证结果后暂停，直到调用 release；
// 用于确定性地复现“口令已验证但改密/重置先提交”的并发时序。
func (h *fakeHasher) armVerifyGate() (entered <-chan struct{}, release func()) {
	h.mu.Lock()
	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	h.verifyGateEntered = enteredCh
	h.verifyGateRelease = releaseCh
	h.mu.Unlock()
	var once sync.Once
	return enteredCh, func() { once.Do(func() { close(releaseCh) }) }
}

func (h *fakeHasher) enter() {
	h.mu.Lock()
	h.active++
	if h.active > h.maxActive {
		h.maxActive = h.active
	}
	h.mu.Unlock()
}

func (h *fakeHasher) leave() {
	h.mu.Lock()
	h.active--
	h.mu.Unlock()
}

func (h *fakeHasher) Hash(password []byte) (string, error) {
	h.enter()
	defer h.leave()
	h.mu.Lock()
	delay := h.delay
	h.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	h.mu.Lock()
	h.hashCalls++
	h.hashSeq++
	n := h.hashSeq
	fail := h.failHash
	h.mu.Unlock()
	if fail != nil {
		return "", fail
	}
	salt := make([]byte, 16)
	binary.BigEndian.PutUint64(salt[:8], uint64(n))
	copy(salt[8:], []byte("containixfake1"))
	sum := sha256.Sum256(append(append([]byte{}, salt...), password...))
	encoded := "$argon2id$v=19$m=65536,t=3,p=4$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(sum[:])
	h.mu.Lock()
	h.hashes = append(h.hashes, encoded)
	h.mu.Unlock()
	return encoded, nil
}

func (h *fakeHasher) Verify(password []byte, encoded string) (bool, bool, error) {
	h.enter()
	defer h.leave()
	h.mu.Lock()
	delay := h.delay
	h.verifyCalls = append(h.verifyCalls, encoded)
	fail := h.failVerify
	rehash := h.needsRehash
	h.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if fail != nil {
		return false, false, fail
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, false, errors.New("fake: invalid hash")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != 16 {
		return false, false, errors.New("fake: invalid salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != 32 {
		return false, false, errors.New("fake: invalid hash")
	}
	sum := sha256.Sum256(append(append([]byte{}, salt...), password...))
	ok := subtle.ConstantTimeCompare(sum[:], want) == 1
	if !ok {
		return false, false, nil
	}
	h.mu.Lock()
	gateEntered := h.verifyGateEntered
	gateRelease := h.verifyGateRelease
	h.verifyGateEntered = nil
	h.verifyGateRelease = nil
	h.mu.Unlock()
	if gateEntered != nil {
		close(gateEntered)
		<-gateRelease
	}
	return true, rehash, nil
}

type testEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	fh    *fakeHasher
	audit *auditRecorder
	svc   *identity.Service
}

func newTestEnv(t *testing.T, st *store.Store, opts ...identity.Option) *testEnv {
	t.Helper()
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatalf("NewDefaultSuite: %v", err)
	}
	fh := newFakeHasher()
	audit := &auditRecorder{}
	writer, err := auditpkg.NewWriter(st, auditpkg.WriterOptions{ReplicaID: "identity-test"})
	if err != nil {
		t.Fatalf("audit.NewWriter: %v", err)
	}
	allOpts := append([]identity.Option{
		identity.WithPasswordHasher(fh),
		identity.WithAuditSink(audit),
		identity.WithAuditWriter(writer),
	}, opts...)
	svc, err := identity.New(st, suite, allOpts...)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	return &testEnv{t: t, ctx: context.Background(), st: st, fh: fh, audit: audit, svc: svc}
}

func (e *testEnv) serviceWith(opts ...identity.Option) *identity.Service {
	e.t.Helper()
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		e.t.Fatalf("NewDefaultSuite: %v", err)
	}
	base := []identity.Option{
		identity.WithPasswordHasher(e.fh),
		identity.WithAuditSink(e.audit),
	}
	svc, err := identity.New(e.st, suite, append(base, opts...)...)
	if err != nil {
		e.t.Fatalf("identity.New: %v", err)
	}
	return svc
}

func (e *testEnv) writeSettings(document string) {
	e.t.Helper()
	now := store.CurrentMillisExpr(e.st.Dialect())
	_, err := e.st.Exec(e.ctx,
		"INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at) VALUES (1, 1, ?, 'test', "+now+", "+now+") ON CONFLICT(id) DO UPDATE SET document=excluded.document",
		document)
	if err != nil {
		e.t.Fatalf("write settings: %v", err)
	}
}

func (e *testEnv) mustRegister(email, password, displayName string) identity.RegisterResult {
	e.t.Helper()
	res, appErr := e.svc.Register(e.ctx, identity.RegisterInput{Email: email, Password: password, DisplayName: displayName})
	if appErr != nil {
		e.t.Fatalf("Register(%s): %v", email, appErr)
	}
	return res
}

func (e *testEnv) mustLogin(email, password string) identity.LoginResult {
	e.t.Helper()
	res, appErr := e.svc.Login(e.ctx, email, password)
	if appErr != nil {
		e.t.Fatalf("Login(%s): %v", email, appErr)
	}
	return res
}

func (e *testEnv) queryInt(query string, args ...any) int64 {
	e.t.Helper()
	var n int64
	if err := e.st.QueryRow(e.ctx, query, args...).Scan(&n); err != nil {
		e.t.Fatalf("queryInt(%q): %v", query, err)
	}
	return n
}

func (e *testEnv) queryString(query string, args ...any) string {
	e.t.Helper()
	var s string
	if err := e.st.QueryRow(e.ctx, query, args...).Scan(&s); err != nil {
		e.t.Fatalf("queryString(%q): %v", query, err)
	}
	return s
}

func (e *testEnv) nowMillis() int64 {
	e.t.Helper()
	now, err := e.st.CurrentMillis(e.ctx)
	if err != nil {
		e.t.Fatalf("CurrentMillis: %v", err)
	}
	return now
}

func (e *testEnv) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.st.Exec(e.ctx, query, args...); err != nil {
		e.t.Fatalf("exec(%q): %v", query, err)
	}
}

const (
	testPassword  = "correct horse battery staple"
	testPassword2 = "another long passphrase value"
)

func eachDialect(t *testing.T, fn func(t *testing.T, env *testEnv)) {
	t.Helper()
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		env := newTestEnv(t, st)
		fn(t, env)
	})
}

func requireCode(t *testing.T, appErr *core.Error, code core.Code) {
	t.Helper()
	if appErr == nil {
		t.Fatalf("expected error code %s, got nil", code)
	}
	if appErr.Code != code {
		t.Fatalf("error code = %s, want %s (message=%q)", appErr.Code, code, appErr.Message)
	}
}
