# Build stage (runs natively on host arch and cross-compiles to target arch)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=2.7.0

WORKDIR /app

# Copy go mod files first for better layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build statically linked binary
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-w -s -buildid= -X main.Version=${VERSION}" -o management .

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

WORKDIR /app

# Install docker CLI, compose plugin, and CA certificates
RUN apk add --no-cache docker-cli docker-cli-compose ca-certificates

COPY --from=builder /app/management /app/management
RUN chown root:root /app /app/management \
    && chmod 0755 /app \
    && chmod 0555 /app/management

CMD ["/app/management"]
