package store

import (
	"context"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
)

// 本文件封装 PostgreSQL LISTEN/NOTIFY 的专用连接读/写原语。
// 通知只作为提交后的唤醒提示（ADR 0009）：非持久、可合并/丢失，事实源是 outbox 表。
// 监听使用独立连接（不占用请求连接池）；SQLite 无跨进程通知，由进程内广播替代。

// MaxNotifyPayloadBytes 是 pg_notify 负载的保守上限（PostgreSQL 默认 8000 字节，
// 预留通道/编码开销）；本仓只发送 outbox seq 十进制文本。
const MaxNotifyPayloadBytes = 7900

var notifyChannelPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// ValidateNotifyChannel 校验 PostgreSQL 通知通道名（未加引号的小写标识符）。
func ValidateNotifyChannel(channel string) error {
	if !notifyChannelPattern.MatchString(channel) {
		return errors.New("store: invalid notification channel")
	}
	return nil
}

// ListenPostgres 使用独立连接在 channel 上执行 LISTEN 并阻塞读取通知，直到 ctx
// 取消（返回 nil）或连接/协议失败（返回归一化错误）。ready 在 LISTEN 生效后调用
// （可为 nil），供上层重置重连退避；handler 按到达顺序同步调用，不得阻塞。
func (s *Store) ListenPostgres(ctx context.Context, channel string, ready func(), handler func(payload string)) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if s.dialect != DialectPostgres || s.pool == nil {
		return ErrPostgresOnly
	}
	if err := ValidateNotifyChannel(channel); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := s.pool.Config().ConnConfig.Copy()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return normalizePostgresError(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{channel}.Sanitize()); err != nil {
		return normalizePostgresError(err)
	}
	if ready != nil {
		ready()
	}
	for {
		notification, err := conn.WaitForNotification(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return normalizePostgresError(err)
		}
		if notification == nil {
			continue
		}
		if notification.Channel == channel && handler != nil {
			handler(notification.Payload)
		}
	}
}

// NotifyPostgres 以最佳努力发送一条 PostgreSQL NOTIFY（独立自动提交，不参与业务
// 事务提交成败）。payload 必须不超过 MaxNotifyPayloadBytes；失败由调用方记录并依赖
// outbox 轮询兜底。
func (s *Store) NotifyPostgres(ctx context.Context, channel, payload string) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if s.dialect != DialectPostgres {
		return ErrPostgresOnly
	}
	if err := ValidateNotifyChannel(channel); err != nil {
		return err
	}
	if len(payload) > MaxNotifyPayloadBytes {
		return errors.New("store: notification payload too large")
	}
	if _, err := s.Exec(ctx, "SELECT pg_notify(?, ?)", channel, payload); err != nil {
		return err
	}
	return nil
}
