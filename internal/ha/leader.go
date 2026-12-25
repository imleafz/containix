package ha

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
)

// Job 是仅由 leader 执行的单例维护任务；失去租约时其 ctx 立即取消。
type Job struct {
	Name     string
	Interval time.Duration
	Run      func(ctx context.Context, lease Lease) error
}

// LeaderOption 配置 LeaderManager。
type LeaderOption func(*LeaderManager) error

// WithLeaderHolderID 设置本副本持有者 ID（应与 replicas.id 一致）。
func WithLeaderHolderID(id string) LeaderOption {
	return func(m *LeaderManager) error {
		if id != "" && !validLeaseIdent(id) {
			return ErrInvalidLease
		}
		if id != "" {
			m.holderID = id
		}
		return nil
	}
}

// WithLeaderRole 设置角色（仅 worker/all 参选）。
func WithLeaderRole(role config.Role) LeaderOption {
	return func(m *LeaderManager) error {
		switch role {
		case config.RoleAPI, config.RoleWorker, config.RoleAll:
			m.role = role
		default:
			return ErrInvalidLease
		}
		return nil
	}
}

// WithLeaderName 设置租约名称（默认 maintenance）。
func WithLeaderName(name string) LeaderOption {
	return func(m *LeaderManager) error {
		if !validLeaseIdent(name) {
			return ErrInvalidLease
		}
		m.leaseName = name
		return nil
	}
}

// WithLeaderTTL 设置租约 TTL（默认 30s）。
func WithLeaderTTL(d time.Duration) LeaderOption {
	return func(m *LeaderManager) error {
		if d <= 0 {
			return ErrInvalidLease
		}
		m.ttl = d
		return nil
	}
}

// WithLeaderRenewInterval 设置续约间隔（默认 10s，必须小于 TTL）。
func WithLeaderRenewInterval(d time.Duration) LeaderOption {
	return func(m *LeaderManager) error {
		if d <= 0 {
			return ErrInvalidLease
		}
		m.renewInterval = d
		return nil
	}
}

// WithLeaderAcquireInterval 设置未持有租约时的重试间隔（默认 1s）。
func WithLeaderAcquireInterval(d time.Duration) LeaderOption {
	return func(m *LeaderManager) error {
		if d <= 0 {
			return ErrInvalidLease
		}
		m.acquireInterval = d
		return nil
	}
}

// WithLeaderClock 注入测试时钟（传给 LeaseStore；未注入时使用数据库时间）。
func WithLeaderClock(now func() time.Time) LeaderOption {
	return func(m *LeaderManager) error {
		m.clock = now
		return nil
	}
}

// WithLeaderHAEnabled 传递 HA 配置用于 SQLite fail-closed 判定。
func WithLeaderHAEnabled(enabled bool) LeaderOption {
	return func(m *LeaderManager) error {
		m.haEnabled = enabled
		return nil
	}
}

// WithLeaderEligibility 注入参选资格检查（例如副本存活且 state=active）。
func WithLeaderEligibility(fn func(ctx context.Context) (bool, error)) LeaderOption {
	return func(m *LeaderManager) error {
		m.eligibility = fn
		return nil
	}
}

// WithLeaderLogger 注入结构化日志器。
func WithLeaderLogger(l *slog.Logger) LeaderOption {
	return func(m *LeaderManager) error {
		if l != nil {
			m.logger = l
		}
		return nil
	}
}

// WithLeaderMetrics 注入共享指标基线。
func WithLeaderMetrics(b *metrics.Baseline) LeaderOption {
	return func(m *LeaderManager) error {
		m.metrics = b
		return nil
	}
}

// WithLeaderLeaseStore 注入 LeaseStore（测试/共享时钟）。
func WithLeaderLeaseStore(ls *LeaseStore) LeaderOption {
	return func(m *LeaderManager) error {
		if ls != nil {
			m.leases = ls
		}
		return nil
	}
}

// WithLeaderJobStopTimeout 设置失去租约/停机时等待维护任务退出的上限（默认 5s）。
func WithLeaderJobStopTimeout(d time.Duration) LeaderOption {
	return func(m *LeaderManager) error {
		if d > 0 {
			m.jobStopTimeout = d
		}
		return nil
	}
}

// LeaderManager 负责 PostgreSQL 数据库租约选主與单例维护任务调度；
// SQLite 单进程形态使用本地单实例实现（不写 leader_leases）。
type LeaderManager struct {
	db              store.DB
	leases          *LeaseStore
	isLocal         bool
	role            config.Role
	holderID        string
	leaseName       string
	ttl             time.Duration
	renewInterval   time.Duration
	acquireInterval time.Duration
	jobStopTimeout  time.Duration
	clock           func() time.Time
	haEnabled       bool
	eligibility     func(context.Context) (bool, error)
	logger          *slog.Logger
	metrics         *metrics.Baseline

	jobsMu sync.Mutex
	jobs   []Job
	jobSet map[string]struct{}

	lifecycleMu sync.Mutex
	started     bool
	stopped     bool
	cancel      context.CancelFunc
	done        chan struct{}

	statusMu sync.Mutex
	current  Lease
	leading  bool
}

// NewLeaderManager 构造选主管理器（不启动 goroutine、不产生 IO）。
func NewLeaderManager(db store.DB, opts ...LeaderOption) (*LeaderManager, error) {
	if db == nil {
		return nil, errors.New("ha: nil database")
	}
	m := &LeaderManager{
		db:              db,
		role:            config.RoleAll,
		leaseName:       DefaultLeaseName,
		ttl:             DefaultLeaseTTL,
		renewInterval:   DefaultRenewInterval,
		acquireInterval: DefaultAcquireInterval,
		jobStopTimeout:  5 * time.Second,
		logger:          slog.New(slog.NewJSONHandler(io.Discard, nil)),
		jobSet:          make(map[string]struct{}),
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(m); err != nil {
			return nil, err
		}
	}
	if m.holderID == "" {
		u, err := core.NewUUIDv7()
		if err != nil {
			return nil, err
		}
		m.holderID = u.String()
	}
	if !validLeaseIdent(m.leaseName) || !validLeaseIdent(m.holderID) {
		return nil, ErrInvalidLease
	}
	if m.renewInterval >= m.ttl {
		return nil, fmt.Errorf("%w: renew interval must be shorter than TTL", ErrInvalidLease)
	}
	switch db.Dialect() {
	case store.DialectSQLite:
		if m.haEnabled || m.role != config.RoleAll {
			return nil, ErrHAUnsupportedSQLite
		}
		m.isLocal = true
	case store.DialectPostgres:
		if m.leases == nil {
			lsOpts := []LeaseOption{}
			if m.clock != nil {
				lsOpts = append(lsOpts, WithLeaseClock(m.clock))
			}
			ls, err := NewLeaseStore(db, lsOpts...)
			if err != nil {
				return nil, err
			}
			m.leases = ls
		}
	default:
		return nil, ErrHAUnsupportedSQLite
	}
	return m, nil
}

// HolderID 返回本副本持有者 ID。
func (m *LeaderManager) HolderID() string { return m.holderID }

// LeaseName 返回租约名。
func (m *LeaderManager) LeaseName() string { return m.leaseName }

// RegisterJob 注册单例维护任务；必须在 Start 前调用，名称唯一。
func (m *LeaderManager) RegisterJob(job Job) error {
	if job.Name == "" || job.Interval <= 0 || job.Run == nil {
		return errors.New("ha: invalid leader job")
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.started {
		return errors.New("ha: leader manager already started")
	}
	m.jobsMu.Lock()
	defer m.jobsMu.Unlock()
	if _, exists := m.jobSet[job.Name]; exists {
		return fmt.Errorf("ha: duplicate leader job %q", job.Name)
	}
	m.jobSet[job.Name] = struct{}{}
	m.jobs = append(m.jobs, job)
	return nil
}

// Start 启动选主循环（幂等）。非 worker/all 角色不参选且不执行维护任务。
func (m *LeaderManager) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.stopped {
		return ErrLeaseLost
	}
	if m.started {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.started = true
	m.done = make(chan struct{})
	go func() {
		defer close(m.done)
		if m.isLocal {
			m.runLocal(runCtx)
			return
		}
		m.runLoop(runCtx)
	}()
	return nil
}

// Stop 取消选主循环、停止维护任务并释放租约（若持有）。ctx 控制等待上限。
func (m *LeaderManager) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.lifecycleMu.Lock()
	if !m.started {
		m.stopped = true
		m.lifecycleMu.Unlock()
		return nil
	}
	if m.stopped {
		done := m.done
		m.lifecycleMu.Unlock()
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	m.stopped = true
	cancel := m.cancel
	done := m.done
	m.lifecycleMu.Unlock()
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Status 返回当前持有的租约与是否处于 leader 状态。
func (m *LeaderManager) Status() (Lease, bool) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	return m.current, m.leading
}

// IsLeader 报告当前是否持有 leader 租约。
func (m *LeaderManager) IsLeader() bool {
	_, ok := m.Status()
	return ok
}

func (m *LeaderManager) runLocal(ctx context.Context) {
	now := time.Now
	if m.clock != nil {
		now = m.clock
	}
	nowMs := now().UTC().UnixMilli()
	lease := Lease{
		Name: m.leaseName, HolderID: m.holderID, Term: 1,
		AcquiredAt: core.Millis(nowMs), RenewedAt: core.Millis(nowMs), ExpiresAt: core.Millis(nowMs),
	}
	termCtx, cancelTerm := context.WithCancel(ctx)
	var jobsWg sync.WaitGroup
	m.startJobs(termCtx, lease, &jobsWg)
	m.activate(lease)
	<-ctx.Done()
	cancelTerm()
	m.waitJobs(&jobsWg)
	m.deactivate(lease, "released")
}

func (m *LeaderManager) runLoop(ctx context.Context) {
	if !m.role.RunsWorker() {
		<-ctx.Done()
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		eligible, err := m.isEligible(ctx)
		if err != nil {
			m.logger.Warn("leader eligibility check failed", "event", "leader.eligibility_failed", "error_class", "eligibility_failed", "lease", m.leaseName)
			if !waitCtx(ctx, m.acquireInterval) {
				return
			}
			continue
		}
		if !eligible {
			if !waitCtx(ctx, m.acquireInterval) {
				return
			}
			continue
		}
		acquireCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		lease, err := m.leases.Acquire(acquireCtx, m.leaseName, m.holderID, m.ttl)
		cancel()
		if err == nil {
			if !m.runTerm(ctx, lease) {
				return
			}
			// 失去租约后短暂等待再尝试重新参选。
			if !waitCtx(ctx, m.acquireInterval) {
				return
			}
			continue
		}
		if !errors.Is(err, ErrLeaseHeld) && ctx.Err() == nil {
			m.logger.Warn("leader acquire failed", "event", "leader.acquire_failed", "error_class", "acquire_failed", "lease", m.leaseName)
		}
		if !waitCtx(ctx, m.acquireInterval) {
			return
		}
	}
}

// runTerm 在持有租约期间运行维护任务并续约；返回 false 表示停止，true 表示失锁可重新参选。
func (m *LeaderManager) runTerm(parent context.Context, lease Lease) bool {
	termCtx, cancelTerm := context.WithCancel(parent)
	var jobsWg sync.WaitGroup
	m.startJobs(termCtx, lease, &jobsWg)
	m.activate(lease)

	ticker := time.NewTicker(m.renewInterval)
	defer ticker.Stop()
	for {
		select {
		case <-parent.Done():
			// 立即取消维护任务并清状态/指标与释放租约，再等待阻塞任务退出：
			// IsLeader()/Status()/指标不得在 waitJobs 期间继续声称持有租约。
			cancelTerm()
			m.deactivate(lease, "released")
			m.releaseOnStop(lease)
			m.waitJobs(&jobsWg)
			return false
		case <-ticker.C:
			if parent.Err() != nil {
				continue
			}
			eligible, err := m.isEligible(parent)
			if err == nil && !eligible {
				err = ErrLeaseLost
			}
			if err != nil {
				// 资格失效（如 draining/left）：立即停止副作用并按条件让位，再等待任务退出。
				cancelTerm()
				m.deactivate(lease, "lost")
				m.releaseOnStop(lease)
				m.waitJobs(&jobsWg)
				return true
			}
			renewCtx, cancel := context.WithTimeout(parent, 5*time.Second)
			renewed, renewErr := m.leases.Renew(renewCtx, lease, m.ttl)
			cancel()
			if renewErr != nil {
				m.logger.Warn("leader lease lost", "event", "leader.lost", "error_class", "lease_lost", "lease", m.leaseName)
				// 续约失败立即自围栏：先清状态/指标与取消任务 ctx，阻塞任务退出等待不得
				// 拖延下游依据 IsLeader() 的副作用门控。
				cancelTerm()
				m.deactivate(lease, "lost")
				m.releaseOnStop(lease)
				m.waitJobs(&jobsWg)
				return true
			}
			lease = renewed
			m.statusMu.Lock()
			if m.leading {
				m.current = lease
			}
			m.statusMu.Unlock()
		}
	}
}

func (m *LeaderManager) releaseOnStop(lease Lease) {
	releaseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := m.leases.Release(releaseCtx, lease); err != nil {
		if !errors.Is(err, ErrLeaseLost) {
			m.logger.Warn("leader lease release failed", "event", "leader.release_failed", "error_class", "release_failed", "lease", m.leaseName)
		}
		return
	}
	m.logger.Info("leader released", "event", "leader.released", "lease", m.leaseName, "term", lease.Term)
}

func (m *LeaderManager) isEligible(ctx context.Context) (bool, error) {
	if !m.role.RunsWorker() {
		return false, nil
	}
	if m.eligibility == nil {
		return true, nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return m.eligibility(checkCtx)
}

func (m *LeaderManager) startJobs(ctx context.Context, lease Lease, wg *sync.WaitGroup) {
	m.jobsMu.Lock()
	jobs := append([]Job(nil), m.jobs...)
	m.jobsMu.Unlock()
	for _, job := range jobs {
		job := job
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.runJob(ctx, lease, job)
		}()
	}
}

func (m *LeaderManager) runJob(ctx context.Context, lease Lease, job Job) {
	run := func() {
		if ctx.Err() != nil {
			return
		}
		if err := job.Run(ctx, lease); err != nil && ctx.Err() == nil {
			m.logger.Warn("leader job failed", "event", "leader.job_failed", "job", job.Name, "error_class", "job_failed", "lease", m.leaseName)
		}
	}
	run()
	ticker := time.NewTicker(job.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func (m *LeaderManager) waitJobs(wg *sync.WaitGroup) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(m.jobStopTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		m.logger.Warn("leader jobs did not stop in time", "event", "leader.job_stop_timeout", "lease", m.leaseName)
	}
}

func (m *LeaderManager) activate(lease Lease) {
	m.statusMu.Lock()
	m.current = lease
	m.leading = true
	m.statusMu.Unlock()
	if m.metrics != nil {
		m.metrics.LeaderLeaseHeld.Set(1, m.leaseName)
		m.metrics.LeaderLeaseTerm.Set(float64(lease.Term), m.leaseName)
	}
	m.logger.Info("leader acquired", "event", "leader.acquired", "lease", m.leaseName, "term", lease.Term)
}

func (m *LeaderManager) deactivate(lease Lease, reason string) {
	m.statusMu.Lock()
	m.leading = false
	m.current = Lease{}
	m.statusMu.Unlock()
	if m.metrics != nil {
		m.metrics.LeaderLeaseHeld.Set(0, m.leaseName)
		m.metrics.LeaderLeaseTerm.Set(0, m.leaseName)
	}
	if reason == "lost" {
		m.logger.Warn("leader stopped", "event", "leader.stopped", "lease", m.leaseName, "reason", "lease_lost")
	} else {
		m.logger.Info("leader stopped", "event", "leader.stopped", "lease", m.leaseName, "reason", "released")
	}
}

func waitCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
