# Contributing to 0x40 Cloud

Thank you for your interest in contributing to **0x40 Cloud**!

0x40 Cloud is built around a strict **lightweight `+0` bloat** philosophy: fast, zero-trust, single-command deployable, and easy to audit. Before opening a large pull request, please open an issue or check the roadmap in [README.md](README.md) and [CHANGELOG.md](CHANGELOG.md) to align on design and scope.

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
- **Go 1.26+** (matching `backend/go.mod`)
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

Use `docker-compose.dev.yml` to expose PostgreSQL (`127.0.0.1:5432`), Redis (`127.0.0.1:6379`), and Backend (`127.0.0.1:8080`) on localhost only:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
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
cd backend
go run ./cmd/server
```

---

## Running Tests & Verification

Run the checks for every component you touch before pushing your branch.

### Backend (`backend/`)
```bash
cd backend
go vet ./...
go test -race -coverprofile=coverage.out ./...
govulncheck ./...
go build ./cmd/server
```

*(Install `govulncheck` once via `go install golang.org/x/vuln/cmd/govulncheck@latest`.)*

### Management TUI (`management/`)
```bash
cd management
go vet ./...
go test -race ./...
go build ./...
```

### Frontend (`frontend/vite-project/`)
```bash
cd frontend/vite-project
npm ci
npm audit --omit=dev
npx tsc -b
npm run lint
npm run build
```

### Infrastructure & Compose
```bash
bash -n install.sh
sh -n backend/entrypoint.sh

DB_PASSWORD=dev_db REDIS_PASSWORD=dev_redis \
JWT_SECRET=dev_jwt_secret_at_least_32_characters_long \
ENCRYPTION_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
docker compose config -q
```

---

## Pull Request Checklist

Before requesting a review, verify:

- [ ] Branch follows GitHub Flow (`feat/*`, `fix/*`, `security/*`, `chore/*`) and targets `main`.
- [ ] Commits follow Conventional Commits and history is clean.
- [ ] All relevant unit/race tests (`go test -race`), type checks (`npx tsc -b`), and builds succeed locally.
- [ ] New security-sensitive logic includes regression tests and preserves `0X40V2` encrypted object compatibility.
- [ ] No hardcoded secrets, default passwords, or unnecessary exposed host ports were introduced.
- [ ] User-facing changes update `README.md`, `SECURITY.md`, `.env.example`, or `CHANGELOG.md` as appropriate.
