FROM golang:1.24-alpine AS builder

WORKDIR /app

# Copy go mod files first for better layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build statically linked binary
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o management .

FROM alpine:3.21

WORKDIR /app

# Install docker CLI, compose plugin, and CA certificates
RUN apk add --no-cache docker-cli docker-cli-compose ca-certificates

COPY --from=builder /app/management .

CMD ["./management"]
