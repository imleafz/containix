# Gates

[简体中文](../../zh-CN/dev/gates.md)

## Pre-merge

`mise run verify` runs formatting checks, `go vet`, lint (including actionlint), unit tests and `docs-check`. Path-filtered CI jobs feed one `ci-ok` aggregator, which is the required status check.

`ci-ok` requires `changes` to succeed and every job marked required by the path matrix to succeed; only unmatched paths may skip. Any `failure`, `cancelled` or skipped required job fails, as detailed in [CI](./ci.md).

## Schema parity

SQLite and PostgreSQL schemas are compared after normalization: table names, column families, indexes, unique constraints and nullability. Tests use temporary file databases for SQLite, never `:memory:`. The CI `go` job and nightly `test` job provide a PostgreSQL service and `CONTAINIX_TEST_POSTGRES_DSN`.

## Release gate

Before v1.0.0 or any version declared publicly supported: versioned migrations, upgrade tests and an upgrade guide must exist. The release workflow blocks such a tag if the migration gate is missing.
