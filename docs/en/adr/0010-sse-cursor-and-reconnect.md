# ADR 0010: SSE cursor and reconnect replay

[简体中文](../../zh-CN/adr/0010-sse-cursor-and-reconnect.md)

> Status: Draft (pending review)

## Context

The activity center, long-task progress and environment events rely on a single SSE stream. Browser `EventSource` reconnection is spec-driven (`Last-Event-ID`, event ID semantics), reconnects in multi-replica deployments may land on any replica, and page reloads lose in-memory cursors. We need cross-replica consistent cursor, history truncation and authorization revalidation semantics.

## Decision

- The resumable event stream is fixed at `/api/v1/events/stream` (JSON events and HTML fragment streams share cursor and `id:` semantics; the HTML fragment representation, framing and `reset` frontend presentation are in [Web UI Engineering Conventions](../specs/web-ui-conventions.md) 3.6 and [ADR 0020](./0020-web-ui-engineering-conventions.md), draft pending review, implemented by #45). Live data-plane streams such as container/Pod logs, exec and Docker events do not reuse the outbox cursor and do not replay after disconnect.
- Cursors are opaque to clients, currently encoded as the decimal outbox global `seq`; every data event sets SSE `id:` to that cursor; `reset` events also carry the new baseline cursor.
- Cursor source precedence: non-empty `Last-Event-ID` header > `?cursor=` query parameter > no cursor (tail from the current head without replaying history); malformed values return 400.
- Resume uses the outbox pruning watermark `pruned_through_seq`: cursor below the watermark first sends `event: reset` (`reason=cursor_expired`, with `oldest_retained` and `latest`), then continues with the current head as baseline; cursor above the latest sequence sends `reset` (`reason=cursor_ahead`) with `latest` as baseline; a valid cursor replays authorized events with `seq > cursor` and switches seamlessly to live tailing, deduped by last sent `seq`.
- `reset` semantics: the client must clear incremental local state and refetch authoritative snapshots (page/API), then continue consuming new events from the baseline carried by `reset`.
- Heartbeat comment line `: ping` every 15s (does not advance the cursor); stream starts with `retry: 3000`; clients/proxies should disable response buffering (deployment handled by #36).
- Authorization: pre-connect auth failure returns 401/403 directly; each event is filtered by current database facts (environment visibility + object ownership); while connected, session and permissions are revalidated on each 15s heartbeat, at latest every 30s; on revocation send `reset` (`reason=auth_changed`) then close without further events.
- Backpressure: each connection has a bounded buffer defaulting to 256 events; overflow closes the connection without skipping events; clients reconnect with the last cursor, or take `reset` when outside the retention window.
- This endpoint is exempt from rate-limit counting per ADR 0012; authorization and connection count remain bounded by server resources and authentication.

## Alternatives

- A per-process recent-events ring only: lost when reconnecting to another replica or restarting the process, cannot support multi-replica; rejected.
- WebSocket for the entire event stream: requires reimplementing cursor, reconnect and replay, and browser auto-reconnect semantics are less direct than EventSource; rejected.
- Long polling only: higher latency and request overhead; the product requires a single SSE event stream; rejected.
- Timestamp cursors: same-millisecond ordering is unstable and can miss events; rejected.

## Consequences

- Clients must treat cursors as opaque strings and return them verbatim, and refetch snapshots after `reset`; they must not assume contiguous sequence numbers (database rollback gaps are legal).
- Reconnects beyond the retention window (default 24h) always trigger `reset`; the activity center must refresh data on `reset`.
- SSE connections and cursor, authorization revalidation and backpressure need unit, dual-dialect and integration/browser verification; log streams need explicit "no replay" UI guidance.

## Sources

- https://html.spec.whatwg.org/multipage/server-sent-events.html
- https://www.postgresql.org/docs/current/sql-notify.html
