# Product Specification

[简体中文](../zh-CN/spec.md)

Containix manages Docker Standalone, Docker Swarm and Kubernetes from one control plane. Nodes are either reached directly (socket/TCP) or through an outbound-only agent tunnel.

The capability baseline (pages/routes, API resources and permissions, compatibility and deferred-item dispositions) is in the [Feature–Page–API Alignment Matrix](./specs/feature-page-api-matrix.md) (draft, pending review).

## v0.1.0 scope

Feature parity with the previous implementation, rebuilt from scratch. Major areas:

- Authentication, users, teams, roles, fine-grained RBAC and multi-tenancy
- Environments, nodes, agents, tunnels, ownership leases and event streaming
- Docker resources, Compose, standalone deploy saga and Swarm stacks
- Kubernetes resources and Helm; image scanning and deploy gating
- Audit, compliance export, enterprise identity (OIDC/LDAP/SAML/SCIM), notifications
- Node file access, agent upgrade orchestration, team quotas and white-label branding
- Server-rendered Web UI plus a versioned JSON API for automation and API keys

## Non-functional decisions

Defaults, failure semantics and acceptance methods for multi-replica/HA, leader election, SQLite fail-closed, outbox/LISTEN, SSE cursor, Agent leases/internal forwarding, rate-limit scope, audit hash chain, shared storage and task queue are in the [Non-Functional Capability Decision Table](./specs/non-functional-decisions.md) (draft, pending review) and [ADR 0006–0015](./adr/README.md); nothing is inherited implicitly.

Authentication, sessions and API keys, the authorization chain and permission catalog, password/TOTP/SSO boundaries, break-glass, SSRF/upload/path safety, CSP/security headers/cache/CORS and redaction are in the [Security Baseline](./specs/security-baseline.md) (draft, pending review) and [ADR 0016–0018](./adr/README.md); rate-limit tiers align with that baseline.

API versioning, response envelope, error model and codes, pagination/filtering/field selection, idempotency/concurrency/batch, htmx 4 fragment response conventions, OpenAPI 3.2.1 generation and validation gate, route registry metadata and shared page/API service boundaries are in the [API Contract, Error Model and Route Conventions](./specs/api-contract.md) (draft, pending review) and [ADR 0019](./adr/0019-api-contract-and-route-conventions.md).

The Web UI engineering conventions (draft, pending review) fix page/fragment routing with no locale prefix, htmx 4 explicit inheritance/422/fragments/SSE fragment stream, templ layering and thin handlers, JS interaction islands and strict CSP, content-hashed static assets, theme/white-label injection boundaries, i18n copy and missing-key checks, accessibility and browser support matrix; see the [Web UI Engineering Conventions](./specs/web-ui-conventions.md) and [ADR 0020](./adr/0020-web-ui-engineering-conventions.md).

The Agent and Tunnel Protocol v1 (draft, pending review) fixes the outbound-only Agent single-port WebSocket + yamux tunnel, close codes/keepalive/reconnect backoff, control-plane JSON messages, data-plane stream prelude and virtual host dialer, Docker/K8s reverse proxy, node file channel, TCP relay, unified user exec frame protocol, Agent proxy policy filtering, internal forwarding contract and security/redaction boundaries; see [Agent and Tunnel Protocol v1](./specs/agent-tunnel-protocol-v1.md), [ADR 0021](./adr/0021-agent-tunnel-protocol-v1.md) and [ADR 0022](./adr/0022-agent-runtime-policy-and-version-compatibility.md), with executable constants/frame tests in `internal/tunnel/protocol`.

The deployment, observability and external tooling baseline (draft, pending review; ADR 0023/0024) fixes roles/ports/probes, `CONTAINIX_*` configuration and startup fail-closed behavior, log/metric/pprof protection, TLS/trusted proxies and the client-IP chain, Helm `4.3.3`/Trivy `0.77.0`/kubectl boundaries and offline policy, backup/recovery/keyring, and image static/non-root/read-only-root/SBOM/signing constraints; see [Deployment, Observability and External Tooling Baseline](./specs/deployment-observability-baseline.md), with executable constants/endpoint tables in `internal/opsbaseline`. #38/#40/#41/#42/#43 landed the configuration/Store/crypto/observability, base HTTP middleware and route-registry/access-surface core; remaining runtime code and images (#103/#117/#122/#153/#154/#156/#157/#155 etc.) are still being completed and the baseline is not yet fully implemented.

The CryptoSuite contract, private implementation assembly, keyring/rotation and default-build no-SM checks (draft, pending review) are in the [CryptoSuite, Private Assembly and Keyring Specification](./specs/crypto-suite-and-keyring.md) and [ADR 0025](./adr/0025-crypto-suite-private-assembly-and-key-rotation.md); default public builds use only standard cryptography (AES-256-GCM, HMAC-SHA256, SHA-256, Argon2id, etc.), public repositories and binaries must not contain ShangMi/private implementations, private builds inject providers via a `containix_private_crypto` private overlay, and `mise run crypto-check` plus binary checks are wired into verify/CI/image gates.

Before v1.0.0 there is no database migration guarantee; the release docs state this explicitly.
