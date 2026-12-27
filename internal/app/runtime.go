package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/events"
	"github.com/imleafz/containix/internal/ha"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/worker"
)

const (
	outboxPruneInterval  = time.Minute
	replicaReapInterval  = 10 * time.Second
	shutdownCleanupGrace = 2 * time.Second
)

// runtimeState 装配 #44 后台底座：outbox/事件分发、副本心跳、选主与单例维护、
// 任务队列与 worker。它由 RunFromEnv/NewWithStore 构造并在 App.Start 启动。
type runtimeState struct {
	cfg   config.Config
	log   *slog.Logger
	store *store.Store

	outbox   *events.Outbox
	queue    *worker.Queue
	worker   *worker.Worker
	replicas *ha.ReplicaRegistry
	leader   *ha.LeaderManager

	replicaID string
	replicaOK bool

	rootCtx    context.Context
	rootCancel context.CancelFunc
	hbCtx      context.Context
	hbCancel   context.CancelFunc
	hbWG       sync.WaitGroup

	mu       sync.Mutex
	started  bool
	stopping bool
	stopped  chan struct{}
	closed   bool
}

func newRuntimeState(cfg config.Config, log *slog.Logger, st *store.Store, baseline *metrics.Baseline, replicaID string) (*runtimeState, error) {
	if st == nil {
		return nil, errors.New("app: nil store for runtime")
	}
	if replicaID == "" {
		uid, err := core.NewUUIDv7()
		if err != nil {
			return nil, err
		}
		replicaID = uid.String()
	}
	r := &runtimeState{
		cfg:       cfg,
		log:       log,
		store:     st,
		replicaID: replicaID,
	}
	var err error
	r.outbox, err = events.NewOutbox(st, events.WithRetention(cfg.EventRetention), events.WithLogger(log))
	if err != nil {
		return nil, err
	}
	r.queue, err = worker.NewQueue(st, worker.WithQueueLogger(log), worker.WithQueueMetrics(baseline))
	if err != nil {
		return nil, err
	}
	if st.Dialect() == store.DialectPostgres {
		r.replicas, err = ha.NewReplicaRegistry(st)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Role.RunsWorker() {
		r.worker, err = worker.NewWorker(r.queue, worker.WithWorkerID(r.replicaID), worker.WithWorkerLogger(log))
		if err != nil {
			return nil, err
		}
		leaderOpts := []ha.LeaderOption{
			ha.WithLeaderHolderID(r.replicaID),
			ha.WithLeaderRole(cfg.Role),
			ha.WithLeaderHAEnabled(cfg.HAEnabled),
			ha.WithLeaderLogger(log),
			ha.WithLeaderMetrics(baseline),
		}
		if r.replicas != nil {
			replicas := r.replicas
			leaderOpts = append(leaderOpts, ha.WithLeaderEligibility(func(ctx context.Context) (bool, error) {
				return replicas.IsAlive(ctx, r.replicaID)
			}))
		}
		r.leader, err = ha.NewLeaderManager(st, leaderOpts...)
		if err != nil {
			return nil, err
		}
		if err := r.registerJobs(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *runtimeState) registerJobs() error {
	if r.leader == nil {
		return nil
	}
	if err := r.leader.RegisterJob(ha.Job{
		Name:     "tasks.recover",
		Interval: worker.DefaultSweepInterval,
		Run: func(ctx context.Context, lease ha.Lease) error {
			res, err := r.queue.RecoverExpired(ctx)
			if err != nil {
				return err
			}
			if res.Requeued > 0 || res.Failed > 0 {
				r.log.Info("expired task leases recovered", "event", "worker.tasks_recovered",
					"requeued", res.Requeued, "failed", res.Failed)
			}
			return nil
		},
	}); err != nil {
		return err
	}
	if err := r.leader.RegisterJob(ha.Job{
		Name:     "outbox.prune",
		Interval: outboxPruneInterval,
		Run: func(ctx context.Context, lease ha.Lease) error {
			res, err := r.outbox.Prune(ctx)
			if err != nil {
				return err
			}
			if res.Deleted > 0 {
				r.log.Info("outbox pruned", "event", "outbox.pruned",
					"deleted", res.Deleted, "pruned_through_seq", res.PrunedThroughSeq)
			}
			return nil
		},
	}); err != nil {
		return err
	}
	if err := r.leader.RegisterJob(ha.Job{
		Name:     "tasks.prune",
		Interval: worker.DefaultFinishedTaskPrune,
		Run: func(ctx context.Context, lease ha.Lease) error {
			deleted, err := r.queue.PruneFinished(ctx, worker.DefaultTaskRetention)
			if err != nil {
				return err
			}
			if deleted > 0 {
				r.log.Info("finished tasks pruned", "event", "tasks.pruned", "deleted", deleted)
			}
			return nil
		},
	}); err != nil {
		return err
	}
	if r.replicas != nil {
		if err := r.leader.RegisterJob(ha.Job{
			Name:     "replicas.reap",
			Interval: replicaReapInterval,
			Run: func(ctx context.Context, lease ha.Lease) error {
				reaped, err := r.replicas.ReapStale(ctx)
				if err != nil {
					return err
				}
				if reaped > 0 {
					r.log.Info("stale replicas reaped", "event", "replicas.reaped", "count", reaped)
				}
				return nil
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

func (r *runtimeState) Start() error {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	r.rootCtx, r.rootCancel = context.WithCancel(context.Background())
	r.hbCtx, r.hbCancel = context.WithCancel(r.rootCtx)
	r.stopped = make(chan struct{})
	r.mu.Unlock()

	if err := r.outbox.Start(r.rootCtx); err != nil {
		return err
	}
	if r.replicas != nil {
		regCtx, cancel := context.WithTimeout(r.rootCtx, 5*time.Second)
		_, err := r.replicas.Register(regCtx, ha.RegisterInput{
			ID: r.replicaID, Role: r.cfg.Role, InternalURL: r.cfg.InternalURL,
		})
		cancel()
		if err != nil {
			r.outbox.Stop()
			return err
		}
		r.replicaOK = true
		r.log.Info("replica registered", "event", "replica.registered", "role", string(r.cfg.Role))
		replicas := r.replicas
		id := r.replicaID
		r.hbWG.Add(1)
		go func() {
			defer r.hbWG.Done()
			replicas.RunReplicaHeartbeat(r.hbCtx, id, ha.ReplicaHeartbeatInterval, func(error) {
				r.log.Warn("replica heartbeat failed", "event", "replica.heartbeat_failed", "error_class", "heartbeat_failed")
			})
		}()
	}
	if r.leader != nil {
		if err := r.leader.Start(r.rootCtx); err != nil {
			r.abortStart()
			return err
		}
	}
	if r.worker != nil {
		if err := r.worker.Start(r.rootCtx); err != nil {
			r.abortStart()
			return err
		}
	}
	r.mu.Lock()
	r.started = true
	r.mu.Unlock()
	return nil
}

func (r *runtimeState) abortStart() {
	if r.leader != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownCleanupGrace)
		_ = r.leader.Stop(ctx)
		cancel()
	}
	if r.worker != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownCleanupGrace)
		_ = r.worker.Shutdown(ctx)
		cancel()
	}
	r.outbox.Stop()
	r.hbCancel()
	r.hbWG.Wait()
	if r.replicas != nil && r.replicaOK {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownCleanupGrace)
		_, _ = r.replicas.MarkLeft(ctx, r.replicaID)
		cancel()
	}
	if r.rootCancel != nil {
		r.rootCancel()
	}
}

// Shutdown 排空运行时：标记副本 draining、释放 leader 租约、停止认领并等待 worker
// 宽限结束、停止 outbox、标记副本 left。ctx 控制排空上限。
func (r *runtimeState) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.Lock()
	if !r.started {
		if r.stopping {
			done := r.stopped
			r.mu.Unlock()
			if done == nil {
				return nil
			}
			select {
			case <-done:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		r.mu.Unlock()
		return nil
	}
	if r.stopping {
		done := r.stopped
		r.mu.Unlock()
		if done == nil {
			return nil
		}
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.stopping = true
	done := r.stopped
	r.mu.Unlock()
	defer close(done)

	if r.replicas != nil && r.replicaOK {
		drainCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := r.replicas.MarkDraining(drainCtx, r.replicaID)
		cancel()
		if err != nil {
			r.log.Warn("replica draining mark failed", "event", "replica.drain_failed", "error_class", "mark_failed")
		} else {
			r.log.Info("replica draining", "event", "replica.draining")
		}
	}

	var (
		leaderErr error
		leaderWG  sync.WaitGroup
	)
	if r.leader != nil {
		leaderWG.Add(1)
		go func() {
			defer leaderWG.Done()
			leaderErr = r.leader.Stop(ctx)
		}()
	}
	var workerErr error
	if r.worker != nil {
		workerErr = r.worker.Shutdown(ctx)
	}
	leaderWG.Wait()

	r.outbox.Stop()

	if r.hbCancel != nil {
		r.hbCancel()
	}
	r.hbWG.Wait()
	if r.replicas != nil && r.replicaOK {
		leftCtx, cancel := context.WithTimeout(context.Background(), shutdownCleanupGrace)
		_, err := r.replicas.MarkLeft(leftCtx, r.replicaID)
		cancel()
		if err != nil {
			r.log.Warn("replica left mark failed", "event", "replica.left_failed", "error_class", "mark_failed")
		} else {
			r.log.Info("replica left", "event", "replica.left")
		}
	}
	if r.rootCancel != nil {
		r.rootCancel()
	}
	r.mu.Lock()
	r.started = false
	r.mu.Unlock()
	if workerErr != nil {
		return workerErr
	}
	return leaderErr
}

// Close 兜底停止后台组件（幂等）；在 Store.Close 之前调用。
func (r *runtimeState) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	started := r.started
	stopping := r.stopping
	r.mu.Unlock()
	if started && !stopping {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownCleanupGrace)
		_ = r.Shutdown(ctx)
		cancel()
	}
	if r.outbox != nil {
		r.outbox.Stop()
	}
	if r.rootCancel != nil {
		r.rootCancel()
	}
}

// RegisterHandler 注册任务处理器（必须在 App.Start 前调用）。
func (r *runtimeState) RegisterHandler(taskType string, h worker.Handler) error {
	if r.worker == nil {
		return errors.New("app: worker runtime not enabled for this role")
	}
	return r.worker.Register(taskType, h)
}
