# 0x40 Cloud Documentation

Operational runbooks, architecture policies, and CLI reference for **0x40 Cloud** (`v2.9.0`).

---

## Operational Runbooks

| Runbook | Topics Covered |
| --- | --- |
| [Backup & Restore](backup-and-restore.md) | Secret separation, online SQLite WAL (`.backup` via `su-exec` `PUID:PGID` + `0600` + in-container `integrity_check`) and PostgreSQL (`pg_dump -Fc`) backups, local/S3 ciphertext backup, AIO & multi-container restores, and post-restore verification |
| [External Reverse Proxy](reverse-proxy.md) | Running Single-Container AIO behind external **Caddy**, **Nginx**, or **Traefik v3** with unbuffered streaming, long upload/WebDAV timeouts, accurate forwarded headers, and `/metrics` + `/metrics/*` lockdown |
| [SSO (OIDC), ForwardAuth & Passkeys](sso-oidc-passkeys.md) | OIDC Discovery + PKCE (`S256`) + JWKS (`RS256/384/512`, `ES256/384/512`) for **Pocket ID**, **Authentik**, **Authelia**, and **Keycloak**; fail-closed `/32` ForwardAuth; FIDO2/WebAuthn Passkeys (`UV=1`) |
| [Disaster Recovery, Key Rotation & Storage Migration](disaster-recovery.md) | Offline Post-Quantum recovery (`0x40 keygen` → `_0x40/manifest.enc` → `0x40 rescue --s3`), zero-downtime O(1) `ENCRYPTION_KEY` rotation (Multi-Container & AIO), File KEK epoch rotation, and `0x40-migrate` `Local ↔ S3` ciphertext migration |

---

## Project Reference & Governance

- [Project Overview & Quick Start](../README.md) — single-container AIO, production Compose stack, S3 presets, architecture diagram, and upgrade notes.
- [Security Policy & Threat Model](../SECURITY.md) — `0X40V2` format, `HKDF-SHA256` subkey derivation, Hybrid `X25519 + ML-KEM-768` KEM combiner, browser WASM SRI vs. offline CLI threat boundary, CSP, container hardening, and vulnerability disclosure.
- [Configuration Reference (`.env.example`)](../.env.example) — annotated environment variables for Docker Compose and AIO (see also [backend/.env.example](../backend/.env.example) for local Go backend development).
- [Contributing Guide](../CONTRIBUTING.md) — GitHub Flow, Conventional Commits, local development setup, and CI verification commands.
- [Changelog](../CHANGELOG.md) — release history and upgrading/breaking notes.
- [Code of Conduct](../CODE_OF_CONDUCT.md) — community guidelines and enforcement contacts.

---

## `0x40` CLI Quick Reference

All commands support global `--json` output and read `OX40_URL`, `OX40_TOKEN`, `OX40_PQ_KEY`, and `S3_*` / `AWS_*` environment variables.

| Command | Purpose |
| --- | --- |
| `printf '%s\n' "$OX40_TOKEN" \| 0x40 login --url <url> --token-stdin` | Save server URL and PAT (`0600`) without exposing the token in shell argv/history |
| `0x40 whoami` | Display authenticated user, server URL, quota usage, and storage backend |
| `0x40 ls [remote-path]` | List files and folders (defaults to `/`) |
| `0x40 mkdir <remote-path>` | Create a remote folder (nested paths supported) |
| `0x40 put <local-file \| -> [remote-path]` | Upload file or `stdin` (`-`) with SHA-256 dedup, chunked resume (`>5 MiB`), and optional `--share`, `--ttl`, `--burn`, `--limit`, `--password-stdin`, `--copy` |
| `0x40 get [--pq-key <key\|file> \| --key-stdin] <remote> [local \| -]` | Download a file (or decrypt a PQ E2EE `.0x40enc` file on the fly) |
| `0x40 rm <remote-path-or-uuid> [--folder]` | Move a file or folder to Trash |
| `0x40 share <remote> [--ttl 24h] [--limit N] [--burn] [--password-stdin] [--copy]` | Create a public share link and optionally copy the URL to the clipboard |
| `0x40 sync <local-dir> <remote-dir> [--delete] [--dry-run]` | One-way SHA-256 delta sync with `.0x40ignore` and local stat-cache |
| `0x40 bisync <local-dir> <remote-dir> [--watch] [--interval 5s] [--conflict keep-both\|local\|remote]` | Bidirectional SHA-256 sync with lockfile, conflict copies, and watch mode |
| `0x40 versions <remote>` / `0x40 restore <remote> <version-id>` | List or restore Copy-on-Write historical file versions |
| `0x40 keygen --out <file> [--force]` | Generate an offline `X25519 + ML-KEM-768` recovery kit (`0600`; refuses to overwrite existing files without `--force`) |
| `0x40 decrypt (--key <key\|file> \| --key-stdin) --object-key <key> <in> <out>` | Decrypt a `.0x40enc` PQ Drop-Box file completely offline |
| `0x40 rescue (--source <dir> \| --s3 [s3-flags]) (--key <key\|file> \| --key-stdin) [--out <dir> \| --verify-only]` | Offline disaster recovery from local storage or S3 (`--verify-only` exits non-zero if any object is missing or fails AEAD/SHA-256 verification) |
| `0x40 completion <bash\|zsh\|fish>` | Print shell autocompletion script |
