package events

import (
	"context"
	"sync"
	"time"
)

// SubscribeOptions 配置事件订阅。
type SubscribeOptions struct {
	// AfterSeq 是增量游标：只投递 seq > AfterSeq 的事件（至少一次，调用方按 seq 去重）。
	AfterSeq int64
	// StartAtHead 为 true 时忽略 AfterSeq，从订阅时的 outbox 头（最新 seq）之后开始投递。
	StartAtHead bool
	// Topics 非空时只投递这些主题的事件（游标仍跨过其他主题的事件）。
	Topics []string
	// Buffer 是本订阅有界队列条数；<=0 时使用 Outbox 默认值（256）。
	Buffer int
}

// Subscription 是事件订阅句柄。Events 由后台分发器投递；Err 在有界缓冲溢出、
// Outbox 停止或读取失败时收到错误；Close/取消 ctx 会停止投递并关闭通道。
type Subscription struct {
	outbox *Outbox
	events chan Event
	errCh  chan error
	done   chan struct{}

	topics  map[string]struct{} // nil 表示不过滤
	nextSeq int64

	closeOnce sync.Once
}

// Subscribe 注册订阅并尽快开始增量投递。需要 Outbox.Start 已启动（或在之后启动）。
func (o *Outbox) Subscribe(ctx context.Context, opts SubscribeOptions) (*Subscription, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	o.lifecycleMu.Lock()
	if o.stopped {
		o.lifecycleMu.Unlock()
		return nil, ErrClosed
	}
	o.lifecycleMu.Unlock()
	next := opts.AfterSeq
	if next < 0 {
		next = 0
	}
	if opts.StartAtHead {
		latest, err := o.LatestSeq(ctx)
		if err != nil {
			return nil, err
		}
		next = latest
	}
	buffer := opts.Buffer
	if buffer <= 0 {
		buffer = o.defaultSubBuf
	}
	if buffer > 4096 {
		buffer = 4096
	}
	var topics map[string]struct{}
	if len(opts.Topics) > 0 {
		topics = make(map[string]struct{}, len(opts.Topics))
		for _, topic := range opts.Topics {
			if topic == "" {
				// 空主题过滤项绝不能退化为“不过滤”，避免放大可见范围。
				return nil, ErrInvalidSubscription
			}
			topics[topic] = struct{}{}
		}
	}
	sub := &Subscription{
		outbox:  o,
		events:  make(chan Event, buffer),
		errCh:   make(chan error, 1),
		done:    make(chan struct{}),
		topics:  topics,
		nextSeq: next,
	}
	o.lifecycleMu.Lock()
	if o.stopped {
		o.lifecycleMu.Unlock()
		return nil, ErrClosed
	}
	o.subsMu.Lock()
	o.subs[sub] = struct{}{}
	o.subsMu.Unlock()
	o.lifecycleMu.Unlock()
	o.wake()
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				sub.Close()
			case <-sub.done:
			}
		}()
	}
	return sub, nil
}

// Events 返回事件通道（只读）。
func (s *Subscription) Events() <-chan Event { return s.events }

// Err 返回错误通道（缓冲 1；溢出/关闭原因在此）。
func (s *Subscription) Err() <-chan error { return s.errCh }

// Done 在订阅关闭（主动关闭、溢出或 Outbox 停止）时关闭。
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Close 取消订阅并关闭通道；幂等、并发安全。
func (s *Subscription) Close() {
	if s == nil || s.outbox == nil {
		return
	}
	s.outbox.subsMu.Lock()
	s.outbox.removeSubLocked(s, nil)
	s.outbox.subsMu.Unlock()
}

func (s *Subscription) closeWith(cause error) {
	s.closeOnce.Do(func() {
		if cause != nil {
			select {
			case s.errCh <- cause:
			default:
			}
		}
		close(s.events)
		close(s.errCh)
		close(s.done)
	})
}

// removeSubLocked 必须在 Outbox.subsMu 持有下调用。
func (o *Outbox) removeSubLocked(sub *Subscription, cause error) {
	delete(o.subs, sub)
	sub.closeWith(cause)
}

func (o *Outbox) dispatchLoop(ctx context.Context) {
	var ticker *time.Ticker
	var tick <-chan time.Time
	if o.pollInterval > 0 {
		ticker = time.NewTicker(o.pollInterval)
		defer ticker.Stop()
		tick = ticker.C
	}
	var (
		retryTimer *time.Timer
		retryC     <-chan time.Time
	)
	defer func() {
		if retryTimer != nil {
			retryTimer.Stop()
		}
	}()
	stopRetryTimer := func() {
		if retryTimer == nil {
			return
		}
		if !retryTimer.Stop() {
			select {
			case <-retryTimer.C:
			default:
			}
		}
		retryTimer = nil
		retryC = nil
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-o.wakeCh:
		case <-tick:
		case <-retryC:
		}
		stopRetryTimer()
		hadError := o.dispatchOnce(ctx)
		if hadError && o.retryDelay > 0 && ctx.Err() == nil {
			retryTimer = time.NewTimer(o.retryDelay)
			retryC = retryTimer.C
		}
	}
}

func (o *Outbox) dispatchOnce(ctx context.Context) bool {
	o.subsMu.Lock()
	if len(o.subs) == 0 {
		o.subsMu.Unlock()
		return false
	}
	subs := make([]*Subscription, 0, len(o.subs))
	for sub := range o.subs {
		subs = append(subs, sub)
	}
	o.subsMu.Unlock()
	hadError := false
	for _, sub := range subs {
		if o.dispatchSub(ctx, sub) {
			hadError = true
		}
	}
	return hadError
}

// dispatchSub 投递单个订阅的增量事件；返回 true 表示遇到可短退避重试的读取错误。
func (o *Outbox) dispatchSub(ctx context.Context, sub *Subscription) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		o.subsMu.Lock()
		if _, ok := o.subs[sub]; !ok {
			o.subsMu.Unlock()
			return false
		}
		after := sub.nextSeq
		o.subsMu.Unlock()

		events, err := o.ReadAfter(ctx, after, defaultDispatchBatch)
		if err != nil {
			if ctx.Err() == nil {
				o.logger.Warn("outbox dispatch read failed", "event", "outbox.dispatch_read_failed", "error_class", "read_failed")
				return true
			}
			return false
		}
		if len(events) == 0 {
			return false
		}
		for _, ev := range events {
			o.subsMu.Lock()
			if _, ok := o.subs[sub]; !ok {
				o.subsMu.Unlock()
				return false
			}
			if ev.Seq > sub.nextSeq {
				sub.nextSeq = ev.Seq
			}
			if sub.topics != nil {
				if _, ok := sub.topics[ev.Topic]; !ok {
					o.subsMu.Unlock()
					continue
				}
			}
			select {
			case sub.events <- ev:
				o.subsMu.Unlock()
			default:
				o.removeSubLocked(sub, ErrBackpressure)
				o.subsMu.Unlock()
				return false
			}
		}
		if len(events) < defaultDispatchBatch {
			return false
		}
	}
}

func (o *Outbox) listenLoop(ctx context.Context) {
	backoff := o.listenerMin
	for {
		if ctx.Err() != nil {
			return
		}
		ready := func() {
			backoff = o.listenerMin
			o.logger.Debug("outbox listener ready", "event", "outbox.listener_ready")
		}
		err := o.listener.ListenPostgres(ctx, o.pgChannel, ready, func(string) { o.wake() })
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			o.logger.Warn("outbox listener disconnected", "event", "outbox.listener_disconnected", "error_class", "listener_disconnected")
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > o.listenerMax {
			backoff = o.listenerMax
		}
		if backoff <= 0 {
			backoff = o.listenerMin
		}
	}
}
