# Contributing to 0x40 Cloud

Thank you for your interest in contributing to **0x40 Cloud**!

0x40 Cloud is built to stay lightweight, auditable, and easy to self-host. Before opening a large pull request, please open a GitHub issue or review [CHANGELOG.md](CHANGELOG.md) to align on design and scope.

Please note that this project follows our [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold it.

---

## Security Vulnerabilities

**Do not open public issues or pull requests for security vulnerabilities.**
Please report security issues privately using GitHub Security Advisories as documented in [SECURITY.md](SECURITY.md).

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

## Running Tests & Verification

Run the checks for every component you touch before pushing your branch (matching `.github/workflows/ci.yml`).

### Backend, Embedded SPA & WASM (`backend/`)
```bash
cd backend
OUT_DIR="$(mktemp -d)"
trap 'rm -rf "$OUT_DIR"' EXIT
go vet ./...
go test -race -coverprofile=coverage.out ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-server" ./cmd/server
go build -trimpath -buildvcs=false -tags embedspa -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-server-aio" ./cmd/server
go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-migrate" ./cmd/migrate
GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40-crypto.wasm" ./cmd/wasm-crypto
# Verify committed WASM binary and Go wasm_exec.js match exact Go 1.26.12 build:
cmp -s "$OUT_DIR/0x40-crypto.wasm" ../frontend/vite-project/public/0x40-crypto.wasm
GOROOT_DIR="$(go env GOROOT)"
WASM_EXEC_SRC="$GOROOT_DIR/lib/wasm/wasm_exec.js"
[ -f "$WASM_EXEC_SRC" ] || WASM_EXEC_SRC="$GOROOT_DIR/misc/wasm/wasm_exec.js"
cmp -s "$WASM_EXEC_SRC" ../frontend/vite-project/public/wasm_exec.js
```

### CLI (`cli/`)
```bash
cd cli
OUT_DIR="$(mktemp -d)"
trap 'rm -rf "$OUT_DIR"' EXIT
go vet ./...
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" -o "$OUT_DIR/0x40" .
```

### Management TUI (`management/`)
```bash
cd management
go vet ./...
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
go build -trimpath -buildvcs=false -ldflags="-w -s -buildid=" ./...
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

### Infrastructure, AIO & Compose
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

### Additional Automated CI Gates (`.github/workflows/ci.yml`)
In addition to the local commands above, GitHub Actions CI runs:
- **Live PostgreSQL 16 + live Redis 7 integration tests (`TEST_POSTGRES_DSN`, `TEST_REDIS_ADDR`)**: validates real database migrations, `REPEATABLE READ` audit chain verification, and live Redis-backed rate limiting, lockouts, burn-lease coordination, and caching against service containers.
- **2-second Go fuzz smoke checks**: runs `-fuzztime=2s` fuzz smoke passes over `backend/internal/crypto` stream-header and bounded-Zstd parsers (`FuzzDecryptStreamHeader`, `FuzzDecryptZstdBounded`) to catch panics or parser regressions on every PR.
- **Hardened container smoke tests**:
  - **`aio` & `backend`**: Phase-1 `root` → `su-exec` privilege-drop smoke tests verifying read-only root filesystems, minimal capabilities, non-root execution, `TMPDIR` routing into upload scratch space, and `/health` + `/readyz` readiness probes.
  - **`frontend`**: live HTTP smoke test against unprivileged Nginx verifying SPA serving, CSP/security headers, and `immutable` caching on content-hashed `.mjs` worker/module bundles.
  - **`management`**: atomic `0600` `.env` write verification under dropped capabilities and Docker-out-of-Docker (DooD) Compose verification.
- **Trivy container image CVE scans**: checks built `aio`, `backend`, `frontend`, and `management` images for fixable `HIGH` and `CRITICAL` OS and library vulnerabilities.

---

## Pull Request Checklist

Before requesting a review, verify:

- [ ] Branch follows GitHub Flow (`feat/*`, `fix/*`, `security/*`, `chore/*`) and targets `main`.
- [ ] Commits follow Conventional Commits and history is clean.
- [ ] All relevant unit/race tests (`go test -race`, `npm test`), fuzz smoke checks (`-fuzztime=2s`), linters (`go vet`, `npx eslint . --max-warnings 0`, `shellcheck -S warning`), type checks (`npx tsc -b`), audits (`govulncheck`, `npm audit --audit-level=moderate`), and builds (including `-tags embedspa`, `cmd/wasm-crypto`, and `cmp -s` for both `0x40-crypto.wasm` and `wasm_exec.js`) succeed locally.
- [ ] New security-sensitive logic includes regression tests and preserves `0X40V2` encrypted object compatibility.
- [ ] No hardcoded secrets, default passwords, or unnecessary exposed host ports were introduced.
- [ ] User-facing changes update `README.md`, `SECURITY.md`, `.env.example`, or `CHANGELOG.md` as appropriate.
