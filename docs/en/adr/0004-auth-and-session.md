# ADR 0004: Authentication and sessions

[简体中文](../../zh-CN/adr/0004-auth-and-session.md)

## Context

There is no SPA, so browser-side JWT access/refresh tokens are unnecessary.

## Decision

Web uses server-side opaque sessions in HttpOnly/Secure/SameSite cookies with CSRF and Origin checks. The JSON API uses API keys. Agent credentials, SCIM tokens and SSO protocol flows remain separate. Authorization is always evaluated per request from database facts.

## Alternatives

Keeping JWT refresh tokens: rejected because it adds revocation complexity without a browser consumer.

## Consequences

Reverse-proxy settings must provide accurate client IP and forwarded-proto headers; SSE/WS connections re-check authorization.

## Sources

https://owasp.org/www-project-cheat-sheets/
