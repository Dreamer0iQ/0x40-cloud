# Multi-stage build for 0x40 Cloud v2 Backend

# Stage 1: Build (runs natively on host arch and cross-compiles to target arch)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /app

RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o server ./cmd/server \
    && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o 0x40-migrate ./cmd/migrate

# Stage 2: Runtime
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk --no-cache add ca-certificates tzdata wget su-exec

WORKDIR /app

RUN adduser -D -u 1000 appuser

COPY --from=builder /app/server /app/server
COPY --from=builder /app/0x40-migrate /app/0x40-migrate
COPY entrypoint.sh /app/entrypoint.sh

RUN chown root:root /app /app/server /app/0x40-migrate /app/entrypoint.sh \
    && chmod 0755 /app /app/entrypoint.sh \
    && chmod 0555 /app/server /app/0x40-migrate \
    && ln -sf /app/0x40-migrate /usr/local/bin/0x40-migrate \
    && mkdir -p /app/storage /tmp/0x40-uploads \
    && chown -R appuser:appuser /app/storage /tmp/0x40-uploads \
    && chmod 0700 /app/storage /tmp/0x40-uploads

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
