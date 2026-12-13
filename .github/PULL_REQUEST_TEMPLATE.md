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
- [ ] Production `docker-compose.yml` exposes no internal ports (PostgreSQL, Redis, Backend, Frontend remain internal-only).

## Testing & Verification Checklist

- [ ] Backend verified (`cd backend && go vet ./... && go test -race ./... && go build ./cmd/server`)
- [ ] Management TUI verified (`cd management && go vet ./... && go test -race ./... && go build ./...`)
- [ ] Frontend verified (`cd frontend/vite-project && npx tsc -b && npm run build`)
- [ ] Scripts & Compose validated (`bash -n install.sh`, `docker compose config -q`)
- [ ] Documentation / `CHANGELOG.md` updated where applicable
