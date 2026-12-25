# Architecture Decision Records

[简体中文](../../zh-CN/adr/README.md)

- [0001 Go 1.27 and htmx 4 stack](./0001-go-htmx-stack.md)
- [0002 Schema and migration policy](./0002-schema-and-migration.md)
- [0003 Web and API boundary](./0003-web-and-api.md)
- [0004 Authentication and sessions](./0004-auth-and-session.md)
- [0005 Dependency and CI policy](./0005-dependency-and-ci.md)
- [0006 Multi-replica and high-availability topology](./0006-multi-replica-ha.md) (draft, pending review)
- [0007 PostgreSQL leader election and database leases](./0007-postgres-leader-election.md) (draft, pending review)
- [0008 SQLite single-process mode and fail-closed boundaries](./0008-sqlite-fail-closed.md) (draft, pending review)
- [0009 Transactional outbox and LISTEN/NOTIFY](./0009-outbox-and-listen-notify.md) (draft, pending review)
- [0010 SSE cursor and reconnect replay](./0010-sse-cursor-and-reconnect.md) (draft, pending review)
- [0011 Agent ownership leases, internal forwarding and draining](./0011-agent-ownership-forwarding-drain.md) (draft, pending review)
- [0012 Rate-limit scope and failure semantics](./0012-rate-limit-scope.md) (draft, pending review)
- [0013 Audit hash chain and tamper-evidence anchors](./0013-audit-hash-chain.md) (draft, pending review)
- [0014 Shared storage constraints and readiness write probe](./0014-shared-storage.md) (draft, pending review)
- [0015 Task queue and worker lifecycle](./0015-task-queue-worker-lifecycle.md) (draft, pending review)
- [0016 Authentication, sessions and API keys](./0016-authentication-sessions-and-api-keys.md) (draft, pending review)
- [0017 Authorization chain, access surface and denial semantics](./0017-authorization-access-surface-and-denial.md) (draft, pending review)
- [0018 Transport, content and security header baseline](./0018-transport-content-and-security-headers.md) (draft, pending review)
- [0019 API contract, error model and route conventions](./0019-api-contract-and-route-conventions.md) (draft, pending review)
- [0020 Web UI engineering conventions and interaction-island boundaries](./0020-web-ui-engineering-conventions.md) (draft, pending review)
- [0021 Agent Tunnel Protocol v1 and data plane](./0021-agent-tunnel-protocol-v1.md) (draft, pending review)
- [0022 Agent runtime, proxy policy and version compatibility](./0022-agent-runtime-policy-and-version-compatibility.md) (draft, pending review)

Use [template.md](./template.md) for new records. An ADR is effective only after being listed here. Status uses "Draft (pending review)" or "Adopted (pending owner confirmation)"; records not yet reviewed must not be marked adopted.
