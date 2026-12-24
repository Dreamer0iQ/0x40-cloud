# Contributing to 0x40 Cloud

Thank you for your interest in contributing to **0x40 Cloud**!

0x40 Cloud is built to stay lightweight, auditable, and easy to self-host. Before opening a large pull request, please open a GitHub issue or review [CHANGELOG.md](CHANGELOG.md) to align on design and scope.

Please note that this project follows our [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold it.

---

## Security Vulnerabilities

**Do not open public issues or pull requests for security vulnerabilities.**
Please report security issues privately using GitHub Security Advisories as documented in [SECURITY.md](SECURITY.md).

---

## Codebase Map

| Path | Responsibility |
| --- | --- |
| `backend/cmd/{server,migrate,wasm-crypto}/` | Entrypoints for the API/WebDAV server (`-tags embedspa` for AIO), raw-ciphertext `Local ↔ S3` migrator, and browser WASM module |
| `backend/internal/config/` | Environment loading, PostgreSQL/SQLite connection pooling, Redis client setup, and advisory-locked startup migrations |
| `backend/internal/crypto/` | Frozen `0X40V2` streaming AEAD envelope, `HKDF-SHA256` subkey derivation, hybrid `X25519 + ML-KEM-768`, and Go fuzz targets |
| `backend/internal/{handlers,middleware}/` | HTTP routes, `Sec-Fetch-Site` CSRF guard, IPv6 `/64` rate limiting (API/auth, WebDAV auth, OpenGraph), step-up re-auth (local & passwordless SSO + admin control plane), OIDC, ForwardAuth, Passkeys, shares, and Drop-Boxes |
| `backend/internal/{services,repositories,models}/` | Business logic, GORM PostgreSQL/SQLite persistence, strict pre-expiry Redis leases/lockouts, audit hash chain, and runtime `system_settings` |
| `backend/internal/{storage,webdav,exif,spa,metrics}/` | Local (`os.OpenRoot`) & S3 backends, WebDAV server, pure-Go JPEG EXIF parser, embedded SPA + OpenGraph injector, and Prometheus `/metrics` |
| `backend/internal/utils/` | Path sanitization, trusted-proxy CIDR parsing, and HTTP Range/MIME helpers |
| `frontend/vite-project/` | React 19 + TypeScript + Vite SPA, bundled WASM module Web Worker (`SHA-384` SRI), Vitest tests, and standalone Nginx config |
| `cli/` | Static Go `0x40` client (`put`, `get`, `ls`, `share`, `sync`, `bisync`, `versions`, offline PQ `keygen`/`decrypt`/`rescue`) |
| `management/` | Interactive `0x40-cloud` host management TUI (atomic `0600` `.env` editor and Docker-out-of-Docker Compose wrapper) |
| `docs/` | Operational runbooks (`backup-and-restore`, `reverse-proxy`, `sso-oidc-passkeys`, `disaster-recovery`), resource footprint, and troubleshooting FAQ |
| `docker-compose*.yml`, `Dockerfile.aio`, `Caddyfile`, `install.sh` | Multi-container production stack, single-container AIO image/Compose, local dev override, Caddy TLS proxy, and host installer |

---

## Workflow & Branching (GitHub Flow)

`main` is a protected branch and is always kept releasable.

1. Fork the repository (or create a branch if you have write access) from `main`.
2. Name your branch using one of the standard prefixes:
   - `feat/<short-topic>` — new features or user-facing capabilities
   - `fix/<short-topic>` — bug fixes
   - `security/<short-topic>` — security hardening or cryptographic fixes
   - `chore/<short-topic>` — CI/CD, tooling, dependency updates, refactoring, or docs
3. Keep pull requests focused, small, and reviewable — one logical change per PR.
4. Open a pull request against `main` and fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md). All required CI checks must pass before merge.

---

## Commit Conventions

We follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<optional-scope>): <concise imperative summary>
```

Common types:
- `feat`: A new feature (e.g., `feat(share): add optional download expiry`)
- `fix`: A bug fix (e.g., `fix(crypto): reject truncated trailing chunk`)
- `security`: Security hardening or vulnerability mitigation (e.g., `security(auth): enforce TOTP replay cache`)
- `chore`: Maintenance, build, release, or dependency chores (e.g., `chore(ci): enable multi-arch docker builds`)
- `ci`: GitHub Actions or workflow updates
- `docs`: Documentation-only changes
- `refactor`: Code restructuring without behavior changes
- `test`: Adding or improving automated tests

For breaking changes, append `!` after the type/scope (e.g., `feat(api)!: ...`) and include a `BREAKING CHANGE:` footer.

---

## Local Development Setup

### Prerequisites
- **Docker** & **Docker Compose v2**
- **Go 1.26.12+** (matching `backend/go.mod`, `cli/go.mod`, and `management/go.mod`)
- **Node.js 22+** & `npm`

### 1. Configure Environment

```bash
git clone https://github.com/Dreamer0iQ/0x40-cloud.git
cd 0x40-cloud

cp .env.example .env
chmod 600 .env
```

Generate local development secrets and fill them into `.env`:

```bash
echo "DB_PASSWORD=$(openssl rand -hex 16)"
echo "REDIS_PASSWORD=$(openssl rand -hex 16)"
echo "JWT_SECRET=$(openssl rand -base64 48)"
echo "ENCRYPTION_KEY=$(openssl rand -hex 32)"
```

### 2. Start Local Dependencies & Dev Stack

Use `docker-compose.dev.yml` to build from local source (including `0x40-crypto.wasm`) and expose PostgreSQL (`127.0.0.1:5432`), Redis (`127.0.0.1:6379`), and Backend (`127.0.0.1:8080`) on localhost only:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d
```

To test the single-container SQLite WAL All-in-One (`Dockerfile.aio`) build locally:

```bash
docker build -f Dockerfile.aio -t ghcr.io/dreamer0iq/0x40-cloud/aio:dev .
IMAGE_TAG=dev docker compose -f docker-compose.aio.yml up -d
```

To run the Vite frontend with hot reload against the local backend:

```bash
cd frontend/vite-project
npm ci
npm run dev
```

To run only PostgreSQL and Redis in Docker while iterating directly on the Go backend:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres redis

# Option A: source root .env and override Docker service hostnames to loopback
set -a && source .env && set +a
(cd backend && DB_HOST=127.0.0.1 REDIS_HOST=127.0.0.1 go run ./cmd/server)

# Option B: create backend/.env from backend/.env.example (matching DB_PASSWORD,
# REDIS_PASSWORD, JWT_SECRET, and ENCRYPTION_KEY from root .env), then run:
#   cp backend/.env.example backend/.env && chmod 600 backend/.env
#   cd backend && go run ./cmd/server
```

---

## Local Verification

Run the checks for every component you touch before pushing your branch (matching `.github/workflows/ci.yml`).

### Backend, Fuzz Targets, Embedded SPA & WASM (`backend/`)
```bash
(
  cd backend
  OUT_DIR="$(mktemp -d)"
  trap 'rm -rf "$OUT_DIR"' EXIT
  go vet ./...
  go test -race -coverprofile=coverage.out ./...
  go test -run=^$ -fuzz=FuzzDecryptStreamHeader -fuzztime=2s ./internal/crypto
  go test -run=^$ -fuzz=FuzzDecryptZstdBounded -fuzztime=2s ./internal/crypto
  go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
  go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-server" ./cmd/server
  go build -trimpath -buildvcs=false -tags embedspa -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-server-aio" ./cmd/server
  go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-migrate" ./cmd/migrate
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-server-arm64" ./cmd/server
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-migrate-arm64" ./cmd/migrate
  GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-crypto.wasm" ./cmd/wasm-crypto
  # Verify committed WASM binary and Go wasm_exec.js match exact Go 1.26.12 build:
  cmp -s "$OUT_DIR/0x40-crypto.wasm" ../frontend/vite-project/public/0x40-crypto.wasm
  GOROOT_DIR="$(go env GOROOT)"
  WASM_EXEC_SRC="$GOROOT_DIR/lib/wasm/wasm_exec.js"
  [ -f "$WASM_EXEC_SRC" ] || WASM_EXEC_SRC="$GOROOT_DIR/misc/wasm/wasm_exec.js"
  cmp -s "$WASM_EXEC_SRC" ../frontend/vite-project/public/wasm_exec.js
)
```

### Live PostgreSQL 16 + Live Redis 7 Integration Tests (`backend/`)
Run the repository, `REPEATABLE READ` service/audit, and live Redis integration suites (including WebDAV Redis lock heartbeat renewal) locally against `docker-compose.dev.yml` (use a dedicated `0x40_cloud_test` database and a disposable Redis instance on port `16379`, because `TestRedisIntegration` calls `FlushDB` before and after each test and port `6379` may already be bound by `docker-compose.dev.yml`):

```bash
# 1. Start PostgreSQL 16 from docker-compose.dev.yml on 127.0.0.1:5432 and ensure the test DB exists
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres

(
  set -a && source .env && set +a
  docker compose exec -T postgres psql -U postgres -tc \
    "SELECT 1 FROM pg_database WHERE datname = '0x40_cloud_test'" \
    | grep -q 1 || docker compose exec -T postgres createdb -U postgres 0x40_cloud_test

  # 2. Start a disposable unauthenticated Redis 7 on 127.0.0.1:16379 so it never collides with
  #    docker-compose.dev.yml's 127.0.0.1:6379 (or leave TEST_REDIS_ADDR unset to fall back to miniredis;
  #    docker-compose.yml's redis service enforces requirepass, whereas TEST_REDIS_ADDR connects without auth)
  docker run --rm -d --name 0x40-test-redis -p 127.0.0.1:16379:6379 redis:7-alpine
  trap 'docker rm -f 0x40-test-redis >/dev/null 2>&1 || true' EXIT

  # 3. Run all four live integration suites
  cd backend
  export TEST_POSTGRES_DSN="postgres://postgres:${DB_PASSWORD}@127.0.0.1:5432/0x40_cloud_test?sslmode=disable"
  export TEST_REDIS_ADDR="127.0.0.1:16379"
  go test -v -count=1 -race ./internal/repositories -run TestPostgresIntegration
  go test -v -count=1 -race ./internal/services -run TestPostgresServiceIntegration
  go test -v -count=1 -race ./internal/services -run TestRedisIntegration
  go test -v -count=1 -race ./internal/webdav -run TestWebDAV_RedisLockHoldHeartbeatRenewal
)
```

### CLI (`cli/`)
```bash
(
  cd cli
  OUT_DIR="$(mktemp -d)"
  trap 'rm -rf "$OUT_DIR"' EXIT
  go vet ./...
  go test -race ./...
  go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
  go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40" .
  # Cross-platform vet & compile verification matching CI:
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-windows-amd64.exe" .
  CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go vet ./...
  CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-darwin-arm64" .
  CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go vet ./...
  CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-linux-arm64" .
)
```

### Management TUI (`management/`)
```bash
(
  cd management
  OUT_DIR="$(mktemp -d)"
  trap 'rm -rf "$OUT_DIR"' EXIT
  go vet ./...
  go test -race ./...
  go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
  go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-cloud-management" .
  # Cross-platform vet & compile verification matching CI:
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-cloud-management-windows-amd64.exe" .
  CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go vet ./...
  CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-cloud-management-darwin-arm64" .
  CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go vet ./...
  CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-cloud-management-linux-arm64" .
)
```

### Frontend (`frontend/vite-project/`)
```bash
cd frontend/vite-project
npm ci
npm audit --audit-level=moderate
npx eslint . --max-warnings 0
npm test
npx tsc -b
npm run build
```

### Infrastructure, Shell Scripts & Compose
```bash
bash -n install.sh
sh -n backend/entrypoint.sh
sh -n backend/entrypoint-aio.sh
shellcheck -S warning install.sh backend/entrypoint.sh backend/entrypoint-aio.sh

DB_PASSWORD=dev_db REDIS_PASSWORD=dev_redis \
JWT_SECRET=dev_jwt_secret_at_least_32_characters_long \
ENCRYPTION_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
sh -c '
  docker compose config -q
  docker compose -f docker-compose.yml -f docker-compose.dev.yml config -q
  docker compose -f docker-compose.aio.yml config -q
'
```

---

## CI Pipeline (`.github/workflows/ci.yml` & `release.yml`)

Every pull request and push to `main` runs the following automated gates:

- **Backend (Go `1.26.12`)**: `go vet ./...`, `go test -race -coverprofile=coverage.out ./...`, **both** 2-second Go fuzz smoke passes (`FuzzDecryptStreamHeader` and `FuzzDecryptZstdBounded`, `-fuzztime=2s` in `./internal/crypto`), reproducible native builds (`0x40-server`, `-tags embedspa`, `0x40-migrate`, `0x40-crypto.wasm`), `CGO_ENABLED=0 GOOS=linux GOARCH=arm64` backend cross-builds (`0x40-server`, `0x40-migrate`), byte-for-byte `cmp -s` verification of committed `0x40-crypto.wasm` and `wasm_exec.js`, and `govulncheck@v1.11.0 ./...`.
- **Live PostgreSQL 16 + Live Redis 7 Integration**: boots pinned `postgres:16-alpine` and `redis:7-alpine` service containers (`TEST_POSTGRES_DSN`, `TEST_REDIS_ADDR`) and executes `TestPostgresIntegration` (`./internal/repositories`), `TestPostgresServiceIntegration` (`./internal/services`, validating real PostgreSQL `REPEATABLE READ` `AuditService.VerifyChain`), `TestRedisIntegration` (`./internal/services`, including Burn-After-Read Redis leases, rate-limit Lua scripts, lockouts, and distributed upload/WebDAV locks), and `TestWebDAV_RedisLockHoldHeartbeatRenewal` (`./internal/webdav`).
- **CLI & Management TUI (Go `1.26.12`)**: `go vet`, `go test -race`, native reproducible builds, **`CGO_ENABLED=0` cross-platform `go vet ./...` and builds (`windows/amd64`, `darwin/arm64`, `linux/arm64`)**, and `govulncheck@v1.11.0` across `cli/` and `management/`.
- **Frontend (Node.js 22)**: `npm ci`, `npm audit --audit-level=moderate`, `npx eslint . --max-warnings 0`, `npm test`, `npx tsc -b`, and `npm run build`.
- **Infra & Config Check**: `bash -n`/`sh -n` and `shellcheck -S warning` on `install.sh`, `backend/entrypoint.sh`, `backend/entrypoint-aio.sh`, **and** the extracted `/usr/local/bin/0x40-cloud` host wrapper generated by `install.sh`; `docker compose config -q` across production, dev, and AIO Compose files; Caddyfile (`caddy validate`) and Nginx (`nginx -t`) validation; and Trivy CVE audits of pinned Compose third-party images (`postgres`, `redis`, `caddy`).
- **Hardened Container Build, Smoke & Trivy CVE Scans (`aio`, `backend`, `frontend`, `management`)**:
  - **Trivy CVE scans**: fails CI (`exit-code: 1`) on fixable `HIGH` or `CRITICAL` OS/library vulnerabilities in every built image.
  - **`aio` & `backend`**: Phase-1 `root` → `su-exec` privilege-drop smoke tests under the production `--read-only` / `--cap-drop=ALL` profile verifying non-root PID 1 (`1000:1000`), `TMPDIR` upload routing, `/data/.0x40-secrets.env` (`0600`), and `/health` + `/readyz`.
  - **`frontend`**: live HTTP smoke test against unprivileged Nginx verifying `GET /`, CSP and security headers, and `immutable` `Cache-Control` headers on content-hashed `.mjs` worker/module bundles.
  - **`management`**: atomic `0600` `.env` write verification under dropped capabilities and Docker-out-of-Docker (DooD) Compose path-resolution checks.
- **Full Production `docker-compose.yml` Stack E2E Smoke Test**: boots the full multi-container production stack (PostgreSQL 16 + Redis 7 + Backend + Frontend + Caddy) and verifies end-to-end health, readiness, and proxy routing.
- **Tagged Release Verification (`.github/workflows/release.yml`)**: enforces **14-point release version synchronization** across Go binaries/WASM/crypto manifest metadata, frontend `package.json`, `package-lock.json`, and WASM assets, `install.sh`, `.env.example`, `management/Dockerfile`, and `docker-compose*.yml` before building multi-arch container images and cross-compiled SLSA-attested binaries.

---

## Pull Request Checklist

Before requesting a review, verify:

- [ ] Branch follows GitHub Flow (`feat/*`, `fix/*`, `security/*`, `chore/*`) and targets `main`.
- [ ] Commits follow Conventional Commits and history is clean.
- [ ] All relevant unit/race tests (`go test -race`, `npm test`), both crypto fuzz targets (`FuzzDecryptStreamHeader` and `FuzzDecryptZstdBounded`, `-fuzztime=2s`), linters (`go vet`, `npx eslint . --max-warnings 0`, `shellcheck -S warning`), type checks (`npx tsc -b`), audits (`govulncheck@v1.11.0`, `npm audit --audit-level=moderate`), and builds (including `-tags embedspa`, `CGO_ENABLED=0 GOOS=linux GOARCH=arm64` backend cross-builds, `cmd/wasm-crypto`, `cmp -s` for both `0x40-crypto.wasm` and `wasm_exec.js`, and `CGO_ENABLED=0` cross-platform `go vet ./...` + builds for `windows/amd64`, `darwin/arm64`, `linux/arm64` on `cli/` and `management/`) succeed locally.
- [ ] Live PostgreSQL 16 + Redis 7 integration tests (`TestPostgresIntegration`, `TestPostgresServiceIntegration`, `TestRedisIntegration`, and `./internal/webdav` `TestWebDAV_RedisLockHoldHeartbeatRenewal`) pass when modifying database, audit, cache, lock, WebDAV, or Burn-After-Read code.
- [ ] New security-sensitive logic includes regression tests and preserves `0X40V2` encrypted object compatibility.
- [ ] No hardcoded secrets, default passwords, or unnecessary exposed host ports were introduced.
- [ ] User-facing changes update `README.md`, `SECURITY.md`, `.env.example`, `docs/`, or `CHANGELOG.md` as appropriate (and release bumps maintain 14-point version sync, including `package-lock.json`).
