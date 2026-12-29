# Stage 1: Build browser-side PQC/ZK WebAssembly crypto module (0x40-crypto.wasm + wasm_exec.js) from source
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS wasm-builder

WORKDIR /src/backend

RUN apk add --no-cache ca-certificates

COPY backend/go.mod backend/go.sum ./
RUN go mod download

COPY backend/ ./

RUN mkdir -p /out \
    && GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o /out/0x40-crypto.wasm ./cmd/wasm-crypto \
    && if [ -f "$(go env GOROOT)/lib/wasm/wasm_exec.js" ]; then \
           cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /out/wasm_exec.js; \
       else \
           cp "$(go env GOROOT)/misc/wasm/wasm_exec.js" /out/wasm_exec.js; \
       fi

# Stage 2: Build Vite React SPA with source-built WASM artifacts (arch-independent static assets)
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS builder

WORKDIR /app

# Copy package files
COPY frontend/vite-project/package*.json ./

# Install dependencies
RUN npm ci

# Copy frontend source and inject source-built WASM crypto bundle
COPY frontend/vite-project/ ./
COPY --from=wasm-builder /out/0x40-crypto.wasm ./public/0x40-crypto.wasm
COPY --from=wasm-builder /out/wasm_exec.js ./public/wasm_exec.js

# Build the app
RUN npm run build

# Stage 3: Production stage (non-root)
FROM nginxinc/nginx-unprivileged:1.31-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e

USER root
ARG APK_UPGRADE_EPOCH=2026-12-24
RUN : "${APK_UPGRADE_EPOCH}" && apk upgrade --no-cache
USER 101

# Copy built files
COPY --from=builder /app/dist /usr/share/nginx/html

# Copy custom nginx config
COPY frontend/vite-project/nginx.conf /etc/nginx/conf.d/default.conf

# Expose non-privileged port
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:8080/ || exit 1

CMD ["nginx", "-g", "daemon off;"]
