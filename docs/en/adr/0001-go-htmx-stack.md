# ADR 0001: Go 1.27 and htmx 4 stack

[简体中文](../../zh-CN/adr/0001-go-htmx-stack.md)

## Context

The new repository starts from scratch. The user chose Go 1.27 and htmx 4 and wants a single Go stack with a server-rendered web UI.

## Decision

Use Go 1.27, one Go module, two binaries (`containix`, `containix-agent`), `templ` components, htmx 4 fragments and Tailwind CSS 4. The runtime image contains only the static binaries and required external tools.

## Alternatives

Keeping a React SPA: rejected because it duplicates state and API surfaces. Plain `html/template`: rejected because 62+ pages need typed components.

## Consequences

Developers must learn templ and htmx 4 conventions, including explicit attribute inheritance and fragment-based responses (Web UI conventions: [Web UI Engineering Conventions](../specs/web-ui-conventions.md) and [ADR 0020](./0020-web-ui-engineering-conventions.md)).

## Sources

https://go.dev/doc/go1.27 · https://four.htmx.org/docs · https://templ.guide
