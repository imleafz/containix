# ADR 0004：认证与会话

[English](../../en/adr/0004-auth-and-session.md)

## 背景

项目没有 SPA，浏览器侧 JWT access/refresh 双 token 不再必要。

## 决策

Web 使用服务端不透明会话，放在 HttpOnly/Secure/SameSite Cookie 中，并做 CSRF 与 Origin 校验。JSON API 使用 API Key；Agent 凭据、SCIM token 与 SSO 协议流程各自独立。授权始终按请求从数据库事实求值。

## 备选方案

保留 JWT refresh token：因无浏览器消费方且增加吊销复杂度而否决。

## 后果

反向代理必须正确传递客户端 IP 与转发协议头；SSE/WS 连接需要重新校验授权。

## 来源

https://owasp.org/www-project-cheat-sheets/
