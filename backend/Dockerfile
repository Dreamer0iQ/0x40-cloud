# Multi-stage build for 0x40 Cloud v2 Backend

# Stage 1: Build (runs natively on host arch and cross-compiles to target arch)
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /app

RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-w -s" -o server ./cmd/server \
    && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-w -s" -o 0x40-migrate ./cmd/migrate

# Stage 2: Runtime
FROM alpine:3.21

RUN apk --no-cache add ca-certificates tzdata wget su-exec

WORKDIR /app

RUN adduser -D -u 1000 appuser

COPY --from=builder /app/server .
COPY --from=builder /app/0x40-migrate .
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh

RUN mkdir -p /app/storage /tmp/0x40-uploads \
    && chown -R appuser:appuser /app /tmp/0x40-uploads \
    && chmod 700 /app/storage /tmp/0x40-uploads

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["./entrypoint.sh"]
