package ha

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }

func TestLeaseStoreAcquireRenewReleaseTermMonotonic(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		var mu sync.Mutex
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
		ls, err := NewLeaseStore(st, WithLeaseClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now }))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		leaseA, err := ls.Acquire(ctx, "maintenance", "holder-a", 30*time.Second)
		if err != nil {
			t.Fatalf("Acquire A: %v", err)
		}
		if leaseA.Term != 1 || leaseA.HolderID != "holder-a" || int64(leaseA.ExpiresAt) != now.Add(30*time.Second).UnixMilli() {
			t.Fatalf("unexpected lease A: %+v", leaseA)
		}
		if _, err := ls.Acquire(ctx, "maintenance", "holder-b", 30*time.Second); !errors.Is(err, ErrLeaseHeld) {
			t.Fatalf("Acquire B while held error=%v, want ErrLeaseHeld", err)
		}
		again, err := ls.Acquire(ctx, "maintenance", "holder-a", 30*time.Second)
		if err != nil || again.Term != 1 {
			t.Fatalf("same holder acquire=%+v err=%v", again, err)
		}
		if _, err := ls.Renew(ctx, Lease{Name: "maintenance", HolderID: "holder-b", Term: 1}, 30*time.Second); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("wrong holder renew error=%v, want ErrLeaseLost", err)
		}
		advance(10 * time.Second)
		renewed, err := ls.Renew(ctx, leaseA, 30*time.Second)
		if err != nil {
			t.Fatalf("Renew: %v", err)
		}
		if int64(renewed.RenewedAt) != now.UnixMilli() || int64(renewed.ExpiresAt) != now.Add(30*time.Second).UnixMilli() {
			t.Fatalf("renewed timestamps: %+v", renewed)
		}
		advance(31 * time.Second)
		if _, err := ls.Renew(ctx, leaseA, 30*time.Second); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expired renew error=%v, want ErrLeaseLost", err)
		}
		leaseB, err := ls.Acquire(ctx, "maintenance", "holder-b", 30*time.Second)
		if err != nil {
			t.Fatalf("takeover acquire: %v", err)
		}
		if leaseB.Term != 2 {
			t.Fatalf("takeover term=%d, want 2", leaseB.Term)
		}
		if _, err := ls.Acquire(ctx, "maintenance", "holder-a", 30*time.Second); !errors.Is(err, ErrLeaseHeld) {
			t.Fatalf("old holder reacquire while held error=%v", err)
		}
		if err := ls.Release(ctx, leaseB); err != nil {
			t.Fatalf("Release B: %v", err)
		}
		if err := ls.Release(ctx, leaseB); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("double release error=%v, want ErrLeaseLost", err)
		}
		leaseC, err := ls.Acquire(ctx, "maintenance", "holder-c", 30*time.Second)
		if err != nil {
			t.Fatalf("acquire after release: %v", err)
		}
		if leaseC.Term != 3 {
			t.Fatalf("term after release=%d, want 3 (monotonic)", leaseC.Term)
		}
		stored, err := ls.Get(ctx, "maintenance")
		if err != nil || stored.HolderID != "holder-c" || stored.Term != 3 {
			t.Fatalf("Get=%+v err=%v", stored, err)
		}
		if _, err := ls.Acquire(ctx, "maintenance", "", 30*time.Second); !errors.Is(err, ErrInvalidLease) {
			t.Fatalf("invalid holder error=%v", err)
		}
	})
}

func TestLeaseStoreConcurrentAcquireOnlyOneWins(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		ls, err := NewLeaseStore(st)
		if err != nil {
			t.Fatal(err)
		}
		const contenders = 8
		start := make(chan struct{})
		var wg sync.WaitGroup
		var winners atomic.Int64
		errCh := make(chan error, contenders)
		for i := 0; i < contenders; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				_, err := ls.Acquire(context.Background(), "maintenance", "holder-"+string(rune('a'+i)), 30*time.Second)
				switch {
				case err == nil:
					winners.Add(1)
				case errors.Is(err, ErrLeaseHeld):
				default:
					errCh <- err
				}
			}(i)
		}
		close(start)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("acquire error: %v", err)
		}
		if winners.Load() != 1 {
			t.Fatalf("winners=%d, want 1", winners.Load())
		}
	})
}

func TestLeaderManagerSQLiteLocalSingleInstance(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	ctx := context.Background()
	if _, err := NewLeaderManager(st, WithLeaderRole(config.RoleWorker)); !errors.Is(err, ErrHAUnsupportedSQLite) {
		t.Fatalf("sqlite worker role error=%v, want ErrHAUnsupportedSQLite", err)
	}
	if _, err := NewLeaderManager(st, WithLeaderHAEnabled(true)); !errors.Is(err, ErrHAUnsupportedSQLite) {
		t.Fatalf("sqlite HA enabled error=%v, want ErrHAUnsupportedSQLite", err)
	}
	if _, err := NewLeaderManager(st, WithLeaderRole(config.RoleAPI)); !errors.Is(err, ErrHAUnsupportedSQLite) {
		t.Fatalf("sqlite api role error=%v, want ErrHAUnsupportedSQLite", err)
	}

	baseline := metrics.NewBaseline("test", "all", "go")
	mgr, err := NewLeaderManager(st, WithLeaderRole(config.RoleAll), WithLeaderMetrics(baseline), WithLeaderLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewLeaderManager: %v", err)
	}
	var calls atomic.Int64
	started := make(chan struct{}, 1)
	if err := mgr.RegisterJob(Job{
		Name: "local", Interval: 15 * time.Millisecond,
		Run: func(ctx context.Context, lease Lease) error {
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RegisterJob(Job{Name: "local", Interval: time.Second, Run: func(context.Context, Lease) error { return nil }}); err == nil {
		t.Fatal("duplicate job accepted")
	}
	if err := mgr.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool { l, ok := mgr.Status(); return ok && l.Term == 1 })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("local leader job did not run")
	}
	if got := baseline.LeaderLeaseHeld.Value("maintenance"); got != 1 {
		t.Fatalf("leader held metric=%v, want 1", got)
	}
	if got := baseline.LeaderLeaseTerm.Value("maintenance"); got != 1 {
		t.Fatalf("leader term metric=%v, want 1", got)
	}
	// SQLite 单进程不写 leader_leases。
	var rows int64
	if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM leader_leases").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("sqlite leader_leases rows=%d err=%v, want 0", rows, err)
	}
	stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := mgr.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if mgr.IsLeader() {
		t.Fatal("still leader after Stop")
	}
	if got := baseline.LeaderLeaseHeld.Value("maintenance"); got != 0 {
		t.Fatalf("leader held metric after stop=%v, want 0", got)
	}
	if got := baseline.LeaderLeaseTerm.Value("maintenance"); got != 0 {
		t.Fatalf("leader term metric after stop=%v, want 0", got)
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not satisfied within %s", timeout)
}

func TestLeaderManagerPostgresElectionFenceAndTakeover(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	ctx := context.Background()
	baseline := metrics.NewBaseline("test", "all", "go")
	short := []LeaderOption{
		WithLeaderTTL(300 * time.Millisecond),
		WithLeaderRenewInterval(40 * time.Millisecond),
		WithLeaderAcquireInterval(20 * time.Millisecond),
		WithLeaderJobStopTimeout(300 * time.Millisecond),
		WithLeaderLogger(discardLogger()),
	}
	mgrA, err := NewLeaderManager(st, append(short, WithLeaderHolderID(mustUUID(t)), WithLeaderMetrics(baseline))...)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	stopped := make(chan struct{})
	if err := mgrA.RegisterJob(Job{
		Name: "blocking", Interval: 10 * time.Millisecond,
		Run: func(ctx context.Context, lease Lease) error {
			select {
			case <-started:
			default:
				close(started)
			}
			<-ctx.Done()
			select {
			case <-stopped:
			default:
				close(stopped)
			}
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgrA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool { _, ok := mgrA.Status(); return ok })
	leaseA, ok := mgrA.Status()
	if !ok || leaseA.Term < 1 {
		t.Fatalf("A not leader: %+v %v", leaseA, ok)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("leader job did not start")
	}
	if got := baseline.LeaderLeaseHeld.Value("maintenance"); got != 1 {
		t.Fatalf("held metric=%v, want 1", got)
	}
	if got := baseline.LeaderLeaseTerm.Value("maintenance"); got != float64(leaseA.Term) {
		t.Fatalf("term metric=%v, want %d", got, leaseA.Term)
	}

	// 第二个副本在 A 持有效租约时不得成为 leader。
	mgrB, err := NewLeaderManager(st, append(short, WithLeaderHolderID(mustUUID(t)))...)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if mgrB.IsLeader() {
		t.Fatal("B became leader while A holds lease")
	}

	// 破坏 A 的租约（换主/递增 term）：A 续约失败必须立即自围栏并取消维护 ctx。
	if _, err := st.Exec(ctx, `UPDATE leader_leases SET holder_id = ?, term = term + 1 WHERE name = ?`, "usurper", DefaultLeaseName); err != nil {
		t.Fatalf("sabotage lease: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool { return !mgrA.IsLeader() })
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("leader job context not canceled on lease loss")
	}
	if got := baseline.LeaderLeaseHeld.Value("maintenance"); got != 0 {
		t.Fatalf("held metric after loss=%v, want 0", got)
	}
	if got := baseline.LeaderLeaseTerm.Value("maintenance"); got != 0 {
		t.Fatalf("term metric after loss=%v, want 0", got)
	}
	stopA, cancelA := context.WithTimeout(ctx, 2*time.Second)
	if err := mgrA.Stop(stopA); err != nil {
		t.Fatalf("Stop A: %v", err)
	}
	cancelA()

	// 释放在位者租约后 B 在 TTL 内接管并递增 term。
	ls, err := NewLeaseStore(st)
	if err != nil {
		t.Fatal(err)
	}
	current, err := ls.Get(ctx, DefaultLeaseName)
	if err != nil {
		t.Fatalf("Get lease: %v", err)
	}
	if current.HolderID != "usurper" || current.Term != leaseA.Term+1 {
		t.Fatalf("unexpected sabotaged lease: %+v", current)
	}
	if err := ls.Release(ctx, current); err != nil {
		t.Fatalf("release usurper: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool { _, ok := mgrB.Status(); return ok })
	leaseB, _ := mgrB.Status()
	if leaseB.Term != leaseA.Term+2 {
		t.Fatalf("B term=%d, want %d", leaseB.Term, leaseA.Term+2)
	}
	stopB, cancelB := context.WithTimeout(ctx, 2*time.Second)
	if err := mgrB.Stop(stopB); err != nil {
		t.Fatalf("Stop B: %v", err)
	}
	cancelB()

	// 优雅释放后下一副本无需等待 TTL 即可接管，term 继续递增。
	mgrC, err := NewLeaderManager(st, append(short, WithLeaderHolderID(mustUUID(t)))...)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrC.Start(ctx); err != nil {
		t.Fatal(err)
	}
	startTime := time.Now()
	waitFor(t, 2*time.Second, func() bool { _, ok := mgrC.Status(); return ok })
	if time.Since(startTime) > 250*time.Millisecond {
		t.Fatalf("takeover after graceful release took %s", time.Since(startTime))
	}
	leaseC, _ := mgrC.Status()
	if leaseC.Term != leaseB.Term+1 {
		t.Fatalf("C term=%d, want %d", leaseC.Term, leaseB.Term+1)
	}
	stopC, cancelC := context.WithTimeout(ctx, 2*time.Second)
	if err := mgrC.Stop(stopC); err != nil {
		t.Fatalf("Stop C: %v", err)
	}
	cancelC()
}

func TestLeaderManagerBlockingJobImmediateFence(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	ctx := context.Background()
	baseline := metrics.NewBaseline("test", "all", "go")
	mgr, err := NewLeaderManager(st,
		WithLeaderHolderID(mustUUID(t)),
		WithLeaderRole(config.RoleWorker),
		WithLeaderTTL(300*time.Millisecond),
		WithLeaderRenewInterval(30*time.Millisecond),
		WithLeaderAcquireInterval(20*time.Millisecond),
		WithLeaderJobStopTimeout(5*time.Second),
		WithLeaderLogger(discardLogger()),
		WithLeaderMetrics(baseline),
	)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	if err := mgr.RegisterJob(Job{
		Name: "blocking", Interval: 10 * time.Millisecond,
		Run: func(ctx context.Context, lease Lease) error {
			select {
			case <-started:
			default:
				close(started)
			}
			// 故意忽略 ctx 取消直到 release，模拟阻塞退出（旧实现 waitJobs 会阻塞 deactivate 5s）。
			<-release
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool { _, ok := mgr.Status(); return ok })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking job did not start")
	}
	if got := baseline.LeaderLeaseHeld.Value("maintenance"); got != 1 {
		t.Fatalf("held metric=%v, want 1", got)
	}
	if _, err := st.Exec(ctx, `UPDATE leader_leases SET holder_id = ?, term = term + 1 WHERE name = ?`, "usurper", DefaultLeaseName); err != nil {
		t.Fatalf("sabotage lease: %v", err)
	}
	start := time.Now()
	waitFor(t, time.Second, func() bool {
		_, leading := mgr.Status()
		return !leading &&
			baseline.LeaderLeaseHeld.Value("maintenance") == 0 &&
			baseline.LeaderLeaseTerm.Value("maintenance") == 0
	})
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("deactivate took %s; must not wait for blocking job", elapsed)
	}
	// 阻塞 job 仍未退出时状态与指标必须已清理。
	releaseOnce.Do(func() { close(release) })
	stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := mgr.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestLeaderManagerEligibilityLossImmediateFenceAndRelease(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	ctx := context.Background()
	baseline := metrics.NewBaseline("test", "all", "go")
	var eligible atomic.Bool
	eligible.Store(true)
	mgr, err := NewLeaderManager(st,
		WithLeaderHolderID(mustUUID(t)),
		WithLeaderRole(config.RoleWorker),
		WithLeaderTTL(300*time.Millisecond),
		WithLeaderRenewInterval(30*time.Millisecond),
		WithLeaderAcquireInterval(20*time.Millisecond),
		WithLeaderJobStopTimeout(5*time.Second),
		WithLeaderLogger(discardLogger()),
		WithLeaderMetrics(baseline),
		WithLeaderEligibility(func(context.Context) (bool, error) { return eligible.Load(), nil }),
	)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	if err := mgr.RegisterJob(Job{
		Name: "blocking", Interval: 10 * time.Millisecond,
		Run: func(ctx context.Context, lease Lease) error {
			select {
			case <-started:
			default:
				close(started)
			}
			<-release
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool { _, ok := mgr.Status(); return ok })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking job did not start")
	}
	eligible.Store(false)
	waitFor(t, time.Second, func() bool {
		_, leading := mgr.Status()
		return !leading &&
			baseline.LeaderLeaseHeld.Value("maintenance") == 0 &&
			baseline.LeaderLeaseTerm.Value("maintenance") == 0
	})
	// 资格失效时立即按条件释放租约，便于其他符合条件的副本接管（不被阻塞 job 拖住）。
	ls, err := NewLeaseStore(st)
	if err != nil {
		t.Fatal(err)
	}
	var takeover Lease
	waitFor(t, time.Second, func() bool {
		var acquireErr error
		takeover, acquireErr = ls.Acquire(ctx, DefaultLeaseName, "takeover", 5*time.Second)
		return acquireErr == nil
	})
	if takeover.Term < 2 {
		t.Fatalf("takeover term=%d, want >=2", takeover.Term)
	}
	if err := ls.Release(ctx, takeover); err != nil {
		t.Fatal(err)
	}
	releaseOnce.Do(func() { close(release) })
	stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := mgr.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestReplicaHeartbeatRejoinsLeftReplica(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	reg, err := NewReplicaRegistry(st)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id := core.MustUUIDv7().String()
	if _, err := reg.Register(ctx, RegisterInput{ID: id, Role: config.RoleWorker}); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.MarkLeft(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Rejoin(ctx, "missing-replica"); !errors.Is(err, ErrReplicaGone) {
		t.Fatalf("Rejoin missing error=%v, want ErrReplicaGone", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var errCount atomic.Int64
	go func() {
		defer close(done)
		reg.RunReplicaHeartbeat(runCtx, id, 15*time.Millisecond, func(error) { errCount.Add(1) })
	}()
	waitFor(t, 2*time.Second, func() bool {
		rep, err := reg.Get(ctx, id)
		alive, aliveErr := reg.IsAlive(ctx, id)
		return err == nil && aliveErr == nil && rep.State == ReplicaActive && rep.LeftAt.IsZero() && rep.DrainingAt.IsZero() && alive
	})
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("heartbeat loop did not stop")
	}
	if errCount.Load() != 0 {
		t.Fatalf("unexpected heartbeat errors: %d", errCount.Load())
	}
	if _, err := reg.Rejoin(ctx, id); !errors.Is(err, ErrReplicaGone) {
		t.Fatalf("Rejoin active error=%v, want ErrReplicaGone", err)
	}
}

func TestLeaderManagerEligibilityAndAPIIneligible(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// api 角色不参选、不执行维护任务。
	api, err := NewLeaderManager(st, WithLeaderRole(config.RoleAPI), WithLeaderTTL(10*time.Second), WithLeaderRenewInterval(time.Second),
		WithLeaderAcquireInterval(20*time.Millisecond), WithLeaderClock(func() time.Time { return now }), WithLeaderLogger(discardLogger()))
	if err != nil {
		t.Fatal(err)
	}
	if err := api.Start(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if api.IsLeader() {
		t.Fatal("api role became leader")
	}
	stopCtx, cancel := context.WithTimeout(ctx, time.Second)
	_ = api.Stop(stopCtx)
	cancel()

	var eligible atomic.Bool
	mgr, err := NewLeaderManager(st, WithLeaderRole(config.RoleWorker), WithLeaderClock(func() time.Time { return now }),
		WithLeaderTTL(10*time.Second), WithLeaderRenewInterval(time.Second), WithLeaderAcquireInterval(20*time.Millisecond),
		WithLeaderLogger(discardLogger()), WithLeaderEligibility(func(context.Context) (bool, error) {
			return eligible.Load(), nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	var jobRuns atomic.Int64
	if err := mgr.RegisterJob(Job{Name: "count", Interval: 10 * time.Millisecond, Run: func(context.Context, Lease) error {
		jobRuns.Add(1)
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Start(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if mgr.IsLeader() || jobRuns.Load() != 0 {
		t.Fatalf("ineligible replica leader=%v jobRuns=%d", mgr.IsLeader(), jobRuns.Load())
	}
	eligible.Store(true)
	waitFor(t, 2*time.Second, func() bool { return mgr.IsLeader() && jobRuns.Load() > 0 })
	stopCtx2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
	if err := mgr.Stop(stopCtx2); err != nil {
		t.Fatal(err)
	}
	cancel2()
}

func TestReplicaRegistryHeartbeatDrainLeaveAndReap(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		var mu sync.Mutex
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
		reg, err := NewReplicaRegistry(st, WithReplicaClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now }))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		id := core.MustUUIDv7().String()
		other := core.MustUUIDv7().String()
		if _, err := reg.Register(ctx, RegisterInput{ID: id, Role: "bad"}); err == nil {
			t.Fatal("invalid role accepted")
		}
		rep, err := reg.Register(ctx, RegisterInput{ID: id, Role: config.RoleWorker, InternalURL: "http://10.0.0.1:8091"})
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		if rep.State != ReplicaActive || int64(rep.HeartbeatAt) != now.UnixMilli() || rep.InternalURL != "http://10.0.0.1:8091" {
			t.Fatalf("unexpected replica: %+v", rep)
		}
		if _, err := reg.Register(ctx, RegisterInput{ID: id, Role: config.RoleWorker}); err == nil {
			t.Fatal("duplicate replica id accepted")
		}
		// 心跳刷新与存活判定。
		advance(5 * time.Second)
		rep, err = reg.Heartbeat(ctx, id)
		if err != nil || int64(rep.HeartbeatAt) != now.UnixMilli() {
			t.Fatalf("Heartbeat=%+v err=%v", rep, err)
		}
		alive, err := reg.IsAlive(ctx, id)
		if err != nil || !alive {
			t.Fatalf("IsAlive=%v err=%v", alive, err)
		}
		advance(16 * time.Second)
		alive, err = reg.IsAlive(ctx, id)
		if err != nil || alive {
			t.Fatalf("stale replica IsAlive=%v err=%v, want false", alive, err)
		}
		list, err := reg.ListAlive(ctx)
		if err != nil || len(list) != 0 {
			t.Fatalf("ListAlive=%+v err=%v, want empty", list, err)
		}
		// 标记 draining 后保留心跳（可续），但不属于存活 active。
		rep, err = reg.MarkDraining(ctx, id)
		if err != nil || rep.State != ReplicaDraining || int64(rep.DrainingAt) != now.UnixMilli() {
			t.Fatalf("MarkDraining=%+v err=%v", rep, err)
		}
		advance(2 * time.Second)
		rep, err = reg.Heartbeat(ctx, id)
		if err != nil || rep.State != ReplicaDraining || int64(rep.HeartbeatAt) != now.UnixMilli() {
			t.Fatalf("draining heartbeat=%+v err=%v", rep, err)
		}
		rep, err = reg.MarkLeft(ctx, id)
		if err != nil || rep.State != ReplicaLeft || int64(rep.LeftAt) != now.UnixMilli() {
			t.Fatalf("MarkLeft=%+v err=%v", rep, err)
		}
		if _, err := reg.Heartbeat(ctx, id); !errors.Is(err, ErrReplicaGone) {
			t.Fatalf("heartbeat after left error=%v, want ErrReplicaGone", err)
		}
		if _, err := reg.MarkDraining(ctx, id); !errors.Is(err, ErrReplicaGone) {
			t.Fatalf("draining after left error=%v, want ErrReplicaGone", err)
		}
		if _, err := reg.MarkLeft(ctx, id); err != nil {
			t.Fatalf("MarkLeft idempotent: %v", err)
		}

		// 失联回收：active 新鲜保留，active 过期与 draining 过期转 left。
		now = now.Add(time.Minute)
		fresh := core.MustUUIDv7().String()
		staleActive := core.MustUUIDv7().String()
		staleDraining := core.MustUUIDv7().String()
		if _, err := reg.Register(ctx, RegisterInput{ID: fresh, Role: config.RoleAPI}); err != nil {
			t.Fatal(err)
		}
		if _, err := reg.Register(ctx, RegisterInput{ID: staleActive, Role: config.RoleWorker}); err != nil {
			t.Fatal(err)
		}
		if _, err := reg.Register(ctx, RegisterInput{ID: staleDraining, Role: config.RoleAll}); err != nil {
			t.Fatal(err)
		}
		if _, err := reg.MarkDraining(ctx, staleDraining); err != nil {
			t.Fatal(err)
		}
		advance(20 * time.Second)
		if _, err := reg.Heartbeat(ctx, fresh); err != nil {
			t.Fatal(err)
		}
		reaped, err := reg.ReapStale(ctx)
		if err != nil || reaped != 2 {
			t.Fatalf("ReapStale=%d err=%v, want 2", reaped, err)
		}
		activeList, err := reg.ListAlive(ctx)
		if err != nil || len(activeList) != 1 || activeList[0].ID != fresh {
			t.Fatalf("ListAlive after reap=%+v err=%v", activeList, err)
		}
		for _, gone := range []string{staleActive, staleDraining} {
			r, err := reg.Get(ctx, gone)
			if err != nil || r.State != ReplicaLeft || r.LeftAt.IsZero() {
				t.Fatalf("reaped replica %s = %+v err=%v", gone, r, err)
			}
		}
		_ = other
	})
}

func TestReplicaHeartbeatLoop(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	reg, err := NewReplicaRegistry(st)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	id := core.MustUUIDv7().String()
	rep, err := reg.Register(ctx, RegisterInput{ID: id, Role: config.RoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var errCount atomic.Int64
	go func() {
		defer close(done)
		reg.RunReplicaHeartbeat(ctx, id, 15*time.Millisecond, func(error) { errCount.Add(1) })
	}()
	time.Sleep(70 * time.Millisecond)
	updated, err := reg.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if int64(updated.HeartbeatAt) <= int64(rep.HeartbeatAt) {
		t.Fatalf("heartbeat did not advance: before=%d after=%d", rep.HeartbeatAt, updated.HeartbeatAt)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("heartbeat loop did not stop")
	}
	if errCount.Load() != 0 {
		t.Fatalf("unexpected heartbeat errors: %d", errCount.Load())
	}
}

func mustUUID(t *testing.T) string {
	t.Helper()
	u, err := core.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

var _ = store.DialectSQLite
