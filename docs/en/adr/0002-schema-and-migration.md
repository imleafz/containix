# ADR 0002: Schema and migration policy

[简体中文](../../zh-CN/adr/0002-schema-and-migration.md)

## Context

The project is experimental and has never been deployed. Early schema changes should be cheap.

## Decision

Before v1.0.0, keep one initial DDL per dialect and no migration chain; schema changes rebuild development data. Before v1.0.0 or any version declared publicly supported, versioned migrations, upgrade tests and an upgrade guide are mandatory.

## Alternatives

Maintaining migrations from day one: rejected because it adds process cost while no users exist.

## Consequences

Pre-v1 releases cannot be upgraded in place. The release workflow must block a supported-version tag if the migration gate is absent.

## Sources

https://www.sqlite.org/lang_ddl.html · https://www.postgresql.org/docs/current/ddl.html
