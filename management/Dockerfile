# Build stage (runs natively on host arch and cross-compiles to target arch)
FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=2.13.0

WORKDIR /app

# Copy go mod files first for better layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build statically linked binary
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-w -s -buildid= -X main.Version=${VERSION}" -o management .

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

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
