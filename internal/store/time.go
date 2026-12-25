package store

import "context"

// CurrentMillisExpr 返回按方言求值当前 UTC 毫秒时间戳的 SQL 表达式。
// 租约、副本心跳、任务可用时间与 outbox 保留期比较必须优先使用数据库时间
// （见数据模型全局约定与 ADR 0007/0015），避免副本时钟偏差。
func CurrentMillisExpr(dialect Dialect) string {
	switch dialect {
	case DialectPostgres:
		return "floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint"
	case DialectSQLite:
		return "CAST(unixepoch('subsec') * 1000 AS INTEGER)"
	default:
		return ""
	}
}

// CurrentMillis 返回数据库时钟的当前 UTC 毫秒时间戳。
func (s *Store) CurrentMillis(ctx context.Context) (int64, error) {
	if err := s.ensureOpen(); err != nil {
		return 0, err
	}
	expr := CurrentMillisExpr(s.dialect)
	if expr == "" {
		return 0, ErrUnsupportedDialect
	}
	var now int64
	if err := s.QueryRow(ctx, "SELECT "+expr).Scan(&now); err != nil {
		return 0, err
	}
	return now, nil
}
