# Multi-stage build for 0x40 Cloud v2 Backend

# Stage 1: Build (runs natively on host arch and cross-compiles to target arch)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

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
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

ARG APK_UPGRADE_EPOCH=2026-12-24
RUN : "${APK_UPGRADE_EPOCH}" \
    && apk upgrade --no-cache \
    && apk --no-cache add ca-certificates tzdata su-exec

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

ENV TEMP_UPLOAD_DIR=/tmp/0x40-uploads \
    TMPDIR=/tmp/0x40-uploads

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- "http://127.0.0.1:${PORT:-8080}/readyz" >/dev/null || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
