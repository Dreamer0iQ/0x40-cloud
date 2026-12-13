# Build stage (runs natively on host arch and cross-compiles to target arch)
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /app

# Copy go mod files first for better layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build statically linked binary
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-w -s" -o management .

FROM alpine:3.25

WORKDIR /app

# Install docker CLI, compose plugin, and CA certificates
RUN apk add --no-cache docker-cli docker-cli-compose ca-certificates

COPY --from=builder /app/management .

CMD ["./management"]
