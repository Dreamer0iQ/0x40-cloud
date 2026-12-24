## Summary

<!-- Describe what this PR changes and why. -->

Closes #

## Type of Change

- [ ] `feat`: New feature (non-breaking)
- [ ] `fix`: Bug fix (non-breaking)
- [ ] `security`: Security hardening or vulnerability fix
- [ ] `docs`: Documentation only
- [ ] `chore` / `ci`: Build, CI/CD, Docker, or dependency maintenance
- [ ] `refactor`: Code refactoring with no functional change
- [ ] `breaking`: Breaking change (requires migration notes and `CHANGELOG.md` update)

## Security & Architecture Checklist

- [ ] No secrets, keys, tokens, or default passwords are hardcoded or logged.
- [ ] Authentication, authorization, CSRF (`Sec-Fetch-Site`), input/path validation, and rate limits were considered.
- [ ] If cryptographic code was touched, `0X40V2` wire format and existing encrypted object compatibility are preserved (or explicitly versioned).
- [ ] Production `docker-compose.yml` exposes no internal ports (PostgreSQL, Redis, Backend, Frontend remain on internal networks only).

## Testing & Verification Checklist (Matches `.github/workflows/ci.yml`)

- [ ] **Backend (`backend/`)**: `go vet ./...`, `go test -race ./...`, both fuzz targets (`FuzzDecryptStreamHeader` and `FuzzDecryptZstdBounded`, `-fuzztime=2s` in `./internal/crypto`), `govulncheck@v1.11.0 ./...`, native builds (`./cmd/server`, `-tags embedspa`, `./cmd/migrate`, `./cmd/wasm-crypto`) + `CGO_ENABLED=0 GOOS=linux GOARCH=arm64` cross-builds (`./cmd/server`, `./cmd/migrate`), and byte-for-byte `cmp -s` verification of both `0x40-crypto.wasm` and `wasm_exec.js`
- [ ] **CLI (`cli/`)**: `go vet ./...`, `go test -race ./...`, `govulncheck@v1.11.0 ./...`, native `go build .`, and `CGO_ENABLED=0` cross-platform `go vet ./...` + builds (`windows/amd64`, `darwin/arm64`, `linux/arm64`)
- [ ] **Management TUI (`management/`)**: `go vet ./...`, `go test -race ./...`, `govulncheck@v1.11.0 ./...`, native `go build .`, and `CGO_ENABLED=0` cross-platform `go vet ./...` + builds (`windows/amd64`, `darwin/arm64`, `linux/arm64`)
- [ ] **Frontend (`frontend/vite-project/`)**: `npm audit --audit-level=moderate`, `npx eslint . --max-warnings 0`, `npm test`, `npx tsc -b`, `npm run build`
- [ ] **Scripts & Compose**: `bash -n install.sh`, `sh -n backend/entrypoint.sh`, `sh -n backend/entrypoint-aio.sh`, `shellcheck -S warning` (including extracted `/usr/local/bin/0x40-cloud` wrapper in CI), and `docker compose config -q` across production, dev, and AIO Compose files
- [ ] **CI Gates**: Verified live PostgreSQL 16 + live Redis 7 integration tests (`TestPostgresIntegration`, `TestPostgresServiceIntegration`, `TestRedisIntegration`, and `./internal/webdav` `TestWebDAV_RedisLockHoldHeartbeatRenewal`), `CGO_ENABLED=0` cross-platform vet/builds (`linux/arm64` backend; `windows/amd64`, `darwin/arm64`, `linux/arm64` CLI/management), Phase-1 `root` → `su-exec` smoke tests (`aio` & `backend`), frontend HTTP + CSP/security-header + `.mjs` immutable cache smoke test, management DooD Compose check, full production `docker-compose.yml` stack E2E smoke test, Trivy CVE scans, and (for releases) 14-point release version sync (including `package-lock.json`) in `.github/workflows/release.yml`
- [ ] Documentation / `.env.example` / `CHANGELOG.md` updated where applicable
