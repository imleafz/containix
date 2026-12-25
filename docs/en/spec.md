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

Multi-replica/HA, leader election, outbox semantics, rate-limit scope and audit tamper evidence are decided per feature in Phase 1 and recorded as ADRs. Nothing is carried over implicitly.

Before v1.0.0 there is no database migration guarantee; the release docs state this explicitly.
