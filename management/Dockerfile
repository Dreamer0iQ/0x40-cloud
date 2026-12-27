# Build stage (runs natively on host arch and cross-compiles to target arch)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=2.13.1

WORKDIR /app

# Copy go mod files first for better layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build statically linked binary
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-w -s -buildid= -X main.Version=${VERSION}" -o management .

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

WORKDIR /app

# Upgrade base packages and install docker CLI, compose plugin, and CA certificates
ARG APK_UPGRADE_EPOCH=2026-12-24
RUN : "${APK_UPGRADE_EPOCH}" \
    && apk upgrade --no-cache \
    && apk add --no-cache docker-cli docker-cli-compose ca-certificates

COPY --from=builder /app/management /usr/local/bin/0x40-management
RUN chown root:root /app /usr/local/bin/0x40-management \
    && chmod 0755 /app \
    && chmod 0555 /usr/local/bin/0x40-management

ENTRYPOINT ["/usr/local/bin/0x40-management"]
