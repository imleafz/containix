# syntax=docker/dockerfile:1
# 多阶段镜像：资源在 Node 阶段构建，运行阶段只保留 Go 静态二进制。
# 运行镜像不含 Node、nginx 或 Next.js。

FROM node:26.15.1-alpine AS assets
WORKDIR /work/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN npm install -g pnpm@12.30.1 && pnpm install --frozen-lockfile
COPY --link web/ ./
RUN pnpm run assets

FROM golang:1.27.5-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY --link cmd/ ./cmd/
COPY --link internal/ ./internal/
COPY --link tools/cryptocheck/ ./tools/cryptocheck/
COPY --link --from=assets /work/internal/ui/static/ ./internal/ui/static/
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/containix ./cmd/containix
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/containix-agent ./cmd/containix-agent
RUN --mount=type=cache,target=/root/.cache/go-build \
    go run ./tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent

FROM gcr.io/distroless/static:nonroot AS runtime
LABEL org.opencontainers.image.source="https://github.com/imleafz/containix"
WORKDIR /app
COPY --link --from=build --chown=65532:65532 /out/ /app/
EXPOSE 8090
USER 65532:65532
ENTRYPOINT ["/app/containix"]
