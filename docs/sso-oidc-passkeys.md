# SSO (OIDC), ForwardAuth & WebAuthn Passkeys

0x40 Cloud supports three passwordless / external authentication mechanisms alongside local Argon2id + TOTP 2FA:

1. **OIDC / SSO** (Authorization Code + mandatory PKCE `S256` + JWKS verification)
2. **Reverse-Proxy ForwardAuth** (strictly fail-closed by direct TCP peer IP)
3. **FIDO2 / WebAuthn Passkeys** (enforcing per-ceremony User Verification `UV=1`)

---

## 1. OIDC / SSO

### Common Parameters (All Providers)

| Setting | Value |
| --- | --- |
| **Callback / Redirect URI** | `https://<your-domain>/api/auth/oidc/callback` |
| **Grant Type** | Authorization Code (`response_type=code`) |
| **PKCE** | Required (`S256` always enforced) |
| **Scopes** | `openid profile email` |
| **Token Signing** | `RS256` / `RS384` / `RS512` (RSA ≥ 2048-bit) or `ES256` / `ES384` / `ES512`, verified against the IdP's JWKS |
| **Client Type** | Confidential (`OIDC_CLIENT_ID` + `OIDC_CLIENT_SECRET`, recommended) or PKCE Public Client (`OIDC_CLIENT_SECRET` optional) |

### Environment Variables & Fail-Closed Defaults

```env
OIDC_ISSUER_URL=https://auth.example.com
OIDC_CLIENT_ID=0x40-cloud
# Recommended for confidential clients; optional for PKCE public clients (PKCE S256 is always enforced)
OIDC_CLIENT_SECRET=<your-client-secret>
OIDC_REDIRECT_URL=https://cloud.example.com/api/auth/oidc/callback
OIDC_DISPLAY_NAME=SSO

# Both default to false (fail-closed):
OIDC_AUTO_REGISTER=false
OIDC_AUTO_LINK_BY_EMAIL=false
```

- **`OIDC_CLIENT_SECRET`**: Recommended for confidential server-side clients (`client_secret_post`), and optional for PKCE public clients (PKCE `S256` is always enforced regardless of whether a client secret is configured).
- **ID Token Verification (`RS256/384/512`, `ES256/384/512` & `azp`)**: ID tokens are verified against the IdP's JWKS (`RS256/384/512` with RSA ≥ 2048-bit, or `ES256/384/512`; unsigned and symmetric `HS*` tokens are rejected). 0x40 Cloud validates `iss`, `exp`, `nonce` (constant-time), `sub`, and `aud` containing `OIDC_CLIENT_ID`, and validates `azp` (Authorized Party) against `OIDC_CLIENT_ID` whenever `azp` is present (and requires it when multiple audiences are present).
- **OIDC Step-Up Re-Authentication (`prompt=login&max_age=0` + `auth_time`)**: When a passwordless OIDC account (`has_local_password=false`) triggers step-up re-authentication, 0x40 Cloud initiates a dedicated OIDC authorization request with **`prompt=login&max_age=0`** so the IdP forces fresh interactive authentication instead of silently reusing an older IdP session cookie. On callback, 0x40 Cloud validates a fresh **`auth_time`** claim in the returned ID token and records **`StepUpVerifiedAt`** on the session (valid for 10 minutes). Ensure your IdP returns `auth_time` when `max_age=0` is requested (standard OIDC Core behavior supported by Pocket ID, Authentik, Authelia, and Keycloak).
- **`OIDC_AUTO_REGISTER=false` (default)**: Unknown OIDC subjects are rejected unless you explicitly set `true` and restrict application access inside your IdP (e.g., via groups or policies).
- **`OIDC_AUTO_LINK_BY_EMAIL=false` (default)**: Prevents an IdP login from silently attaching to an existing local account solely by matching email address.
- **Protected Accounts**: Even when `OIDC_AUTO_LINK_BY_EMAIL=true`, 0x40 Cloud **requires `email_verified: true`** from the IdP and **always blocks email auto-linking** onto **admin**, **TOTP-enabled**, **Passkey-protected**, or **inactive** accounts.
- **Scoped State Cookie**: The signed `oidc_state` cookie is `HttpOnly`, `SameSite`, and path-scoped strictly to `/api/auth/oidc`.

---

### Provider Examples

#### Pocket ID
1. In Pocket ID, open **OIDC Clients → Add OIDC Client**.
2. Set **Callback URLs** to `https://cloud.example.com/api/auth/oidc/callback`.
3. Keep **PKCE** enabled. Keeping **Public Client** disabled (confidential client with `OIDC_CLIENT_SECRET`) is recommended, though PKCE public clients are also supported if you leave `OIDC_CLIENT_SECRET` empty.
4. Copy the generated **Client ID** and **Client Secret** into `.env`:
   ```env
   OIDC_ISSUER_URL=https://id.example.com
   OIDC_CLIENT_ID=<pocket-id-client-id>
   OIDC_CLIENT_SECRET=<pocket-id-client-secret>
   OIDC_REDIRECT_URL=https://cloud.example.com/api/auth/oidc/callback
   OIDC_DISPLAY_NAME=Pocket ID
   ```

#### Authentik
1. Create an **OAuth2/OpenID Provider**:
   - **Client type**: `Confidential` (recommended; or `Public` with PKCE `S256`)
   - **Redirect URIs/Origins (Strict)**: `https://cloud.example.com/api/auth/oidc/callback`
   - **Signing Key**: select an RSA (≥ 2048-bit, `RS256/384/512`) or ECDSA (`ES256/384/512`) certificate (do not leave unset — unsigned/`HS*` ID tokens are rejected).
   - **Scopes**: `openid`, `email`, `profile`.
2. Attach the provider to an **Application** (e.g., slug `0x40-cloud`).
3. Set `OIDC_ISSUER_URL` to match the exact `issuer` field in Authentik's `.well-known/openid-configuration` (note the trailing slash):
   ```env
   OIDC_ISSUER_URL=https://auth.example.com/application/o/0x40-cloud/
   OIDC_CLIENT_ID=<authentik-client-id>
   OIDC_CLIENT_SECRET=<authentik-client-secret>
   OIDC_REDIRECT_URL=https://cloud.example.com/api/auth/oidc/callback
   OIDC_DISPLAY_NAME=Authentik
   ```

#### Authelia
Add a client entry under `identity_providers.oidc.clients` in Authelia's `configuration.yml`:

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: '0x40-cloud'
        client_name: '0x40 Cloud'
        # Generate hash with: authelia crypto hash generate pbkdf2 --variant sha512
        client_secret: '$pbkdf2-sha512$...'
        public: false
        authorization_policy: 'two_factor'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://cloud.example.com/api/auth/oidc/callback'
        scopes:
          - 'openid'
          - 'profile'
          - 'email'
        response_types:
          - 'code'
        grant_types:
          - 'authorization_code'
        userinfo_signed_response_alg: 'none'
        token_endpoint_auth_method: 'client_secret_post'
```

Then configure `.env`:

```env
OIDC_ISSUER_URL=https://auth.example.com
OIDC_CLIENT_ID=0x40-cloud
OIDC_CLIENT_SECRET=<plaintext-client-secret>
OIDC_REDIRECT_URL=https://cloud.example.com/api/auth/oidc/callback
OIDC_DISPLAY_NAME=Authelia
```

#### Keycloak
1. Inside your target Realm, open **Clients → Create client**:
   - **Client type**: `OpenID Connect`
   - **Client ID**: `0x40-cloud`
   - **Client authentication**: `On` (Confidential)
   - **Authentication flow**: `Standard flow` enabled
   - **Valid redirect URIs**: `https://cloud.example.com/api/auth/oidc/callback`
   - **Web origins**: `https://cloud.example.com`
2. Under **Advanced → Advanced settings**, set **Proof Key for Code Exchange Code Challenge Method** to `S256`.
3. Copy the secret from the **Credentials** tab into `.env`:
   ```env
   OIDC_ISSUER_URL=https://keycloak.example.com/realms/myrealm
   OIDC_CLIENT_ID=0x40-cloud
   OIDC_CLIENT_SECRET=<keycloak-client-secret>
   OIDC_REDIRECT_URL=https://cloud.example.com/api/auth/oidc/callback
   OIDC_DISPLAY_NAME=Keycloak
   ```

---

## 2. Fail-Closed Reverse-Proxy ForwardAuth

0x40 Cloud exposes `POST /api/auth/forward-login` (CSRF-protected; `GET` is intentionally not accepted) for setups where an authenticating reverse proxy (Authelia, Authentik Proxy Outpost, Traefik ForwardAuth, Caddy `forward_auth`, Tailscale) injects verified identity headers.

ForwardAuth is **disabled unless BOTH `TRUSTED_PROXY_AUTH_HEADER` and `TRUSTED_PROXY_CIDRS` are configured**.

```env
TRUSTED_PROXY_AUTH_HEADER=Remote-User
TRUSTED_PROXY_EMAIL_HEADER=Remote-Email
# Exact /32 IP of the authenticating reverse proxy — NEVER a broad subnet!
TRUSTED_PROXY_CIDRS=127.0.0.1/32
TRUSTED_PROXY_AUTO_REGISTER=false
```

### Critical Security Rules for `TRUSTED_PROXY_CIDRS`

- **Direct TCP peer check only**: 0x40 Cloud validates the raw TCP `RemoteAddr` against `TRUSTED_PROXY_CIDRS`. It **never** trusts `X-Forwarded-For` for ForwardAuth, and rejects wildcard ranges (`0.0.0.0/0`, `::/0`) and duplicate identity headers.
- **Why `172.16.0.0/12` is too broad**: Docker assigns container bridges from `172.16.0.0/12`. Putting `172.16.0.0/12` in `TRUSTED_PROXY_CIDRS` means *any* container able to reach `backend:8080` (or AIO `:8080`) could forge `Remote-User: admin` and log in as any user.
- **Pin the exact `/32` proxy container IP**:
  - If the authenticating proxy runs on the host and connects to AIO at `127.0.0.1:8080`, set `TRUSTED_PROXY_CIDRS=127.0.0.1/32`.
  - If the proxy runs in Docker, assign it a static IP on a dedicated bridge subnet (e.g., `172.28.0.2`), or inspect its current IP:
    ```bash
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' <proxy-container-name>
    ```
    Then set `TRUSTED_PROXY_CIDRS=172.28.0.2/32`.
- **Strip untrusted headers at the edge**: Configure your reverse proxy to overwrite or drop any client-supplied `Remote-User` / `Remote-Email` headers before invoking ForwardAuth.
- **Admin email-fallback protection**: `TRUSTED_PROXY_EMAIL_HEADER` cannot fall back onto an `admin` account or an account whose username/email disagrees with the primary identity header.
- **ForwardAuth Step-Up Semantics**: Because header-only ForwardAuth relies purely on reverse-proxy identity headers and cannot prove fresh re-authentication (`auth_time`), `StepUpVerifiedAt` is stamped **only during initial 10-minute account onboarding** (when no active or recently revoked session exists). Repeated `POST /api/auth/forward-login` calls, logout+re-login loops, and logins on accounts older than 10 minutes leave `StepUpVerifiedAt` unset (fail closed). For recurring privileged step-up on ForwardAuth accounts (especially admins), set a local password in **Settings → Profile & Password** (plus optional TOTP 2FA) or use OIDC with `auth_time`.

---

## 3. FIDO2 / WebAuthn Passkeys

Passkeys work out of the box over HTTPS (`localhost` is also accepted by browsers for local testing). When `WEBAUTHN_RP_ID` is empty, 0x40 Cloud derives the Relying Party ID and origins dynamically from the request and validates them fail-closed against `ALLOWED_ORIGINS`.

For production deployments behind reverse proxies, set them explicitly:

```env
WEBAUTHN_RP_DISPLAY_NAME=0x40 Cloud
# Bare domain name — NO scheme, NO port, NO path:
WEBAUTHN_RP_ID=cloud.example.com
# Comma-separated exact browser origins (must also appear in ALLOWED_ORIGINS):
WEBAUTHN_RP_ORIGINS=https://cloud.example.com
```

### Important Behavior & Requirements

- **User Verification (`UV=1`) Required**: 0x40 Cloud sets `UserVerification=required` on both registration and login ceremonies and verifies the `UV` authenticator flag on the current assertion. Hardware security keys (such as YubiKey) must have a FIDO2 PIN configured, and platform authenticators (Touch ID, Face ID, Windows Hello, Android biometrics) will prompt for biometric or device PIN verification — touch-only keys without UV are rejected.
- **Discoverable & Email-Scoped Login**: Users can sign in with a discoverable (usernameless) passkey or by entering their email first. For unknown or disabled emails, 0x40 Cloud returns deterministic synthetic credential IDs derived via `HKDF(ENCRYPTION_KEY, "passkey-dummy-id")` so repeated probes cannot enumerate accounts.
- **Scoped Ceremony Cookies**: `passkey_reg_ceremony` and `passkey_login_ceremony` cookies are `HttpOnly`, `SameSite`, and path-scoped strictly to `/api/auth/passkeys`.
- **Step-Up Re-Authentication**: Registering (`POST /api/auth/passkeys/register/begin`) or revoking (`POST /api/auth/passkeys/:id/revoke`, or `DELETE /api/auth/passkeys/:id` with a JSON request body — plaintext password headers are never accepted) a passkey is rate-limited by `authLimiter`, shares the unified `twoFAUserScope` per-user lockout, and requires step-up re-authentication (`current_password` for local-password accounts, or a fresh 10-minute SSO step-up `StepUpVerifiedAt` — enforced via `prompt=login&max_age=0` + mandatory fresh `auth_time` on OIDC — for passwordless accounts, plus a live TOTP or recovery backup code whenever 2FA is enabled). See [Section 4](#4-step-up-re-authentication-local-vs-passwordless-sso) below.
- **Enrollment**: Sign in normally, open **Settings → Security & 2FA → Passkeys (WebAuthn)**, complete step-up verification, register a security key or platform passkey, and verify login in an incognito window before relying on it as your primary login method.
- **RP ID Immutability**: WebAuthn credentials are cryptographically bound to `WEBAUTHN_RP_ID`. Changing your domain later requires signing in with password/TOTP — or completing a fresh OIDC step-up (`StepUpVerifiedAt`) within the 10-minute window for passwordless OIDC accounts — and registering new passkeys under the new RP ID.

---

## 4. Step-Up Re-Authentication (Local vs. Passwordless SSO)

High-privilege account security mutations and admin control-plane actions require fresh step-up re-authentication before execution:

- **Local-password accounts (`has_local_password=true`)**: Must provide `current_password` in the JSON request body (never via plaintext HTTP headers; `POST /api/auth/2fa/disable` accepts `{ password, code }` or `{ current_password, totp_code }`), **plus** a live TOTP or recovery backup code whenever 2FA is enabled on the account.
- **Passwordless OIDC / ForwardAuth auto-provisioned accounts (`has_local_password=false`)**: Accounts provisioned exclusively through OIDC or ForwardAuth do not hold a local password and work **end-to-end across both the API and Web UI** (**Settings → Security & 2FA**, **Settings → API & WebDAV**, **Settings → Profile & Password**, and **Admin** tabs). Instead of a local password (which is omitted, including on `POST /api/auth/2fa/disable`), step-up requires a fresh **`StepUpVerifiedAt`** timestamp within the last 10 minutes (plus a live TOTP or recovery backup code whenever 2FA is enabled):
  - **OIDC accounts**: 0x40 Cloud sends **`prompt=login&max_age=0`** to the IdP and **strictly requires** a fresh **`auth_time`** claim (≤ 10 minutes old) in the returned ID token before setting `StepUpVerifiedAt` (failing closed if `auth_time` is omitted or stale), preventing silent step-up from a stale IdP browser cookie.
  - **ForwardAuth accounts**: Because header-only ForwardAuth carries no cryptographic `auth_time`, `StepUpVerifiedAt` is stamped **only during initial 10-minute account onboarding** (when no active or recently revoked session exists); repeated `POST /api/auth/forward-login` calls or logout+re-login loops fail closed. Set a local password in **Settings → Profile & Password** (plus optional TOTP 2FA) or use OIDC with `auth_time` for recurring privileged step-up.
  - This allows OIDC users to enable and disable 2FA, set a first local password, enroll and revoke Passkeys (including after domain/RP ID changes), mint CLI/WebDAV Personal Access Tokens, and execute admin/crypto control-plane actions cleanly without setting a local password first.

### Protected Endpoints

| Scope | Endpoints |
| --- | --- |
| **Account security mutations** (`authLimiter` + shared `twoFAUserScope` lockout) | `POST /api/auth/2fa/setup`, `POST /api/auth/2fa/disable` (`{ password, code }` or `{ current_password, totp_code }`, omitting password when `has_local_password=false`), `POST /api/auth/change-password` (also sets a first local password when `has_local_password=false`), `POST /api/auth/passkeys/register/begin`, `POST /api/auth/passkeys/:id/revoke` (and `DELETE /api/auth/passkeys/:id` via JSON body — no plaintext password headers), `POST /api/auth/tokens` |
| **Admin & crypto-admin control plane** (`authLimiter` on ALL mutating/action `/api/admin/*` routes + shared `twoFAUserScope` lockout across all step-up-protected admin routes) | `PUT /api/admin/crypto/pq-recovery/public-key`, `POST /api/admin/crypto/manifest/sync`, `POST /api/admin/crypto/rotate-kek`, `POST /api/admin/maintenance/janitor` (step-up + `twoFAUserScope` enforced for destructive `dry_run: false`; only step-up verification is bypassed for read-only `dry_run: true`, while `authLimiter` still applies), `PATCH /api/admin/users/:id`, `DELETE /api/admin/users/:id`, `POST /api/admin/users/:id/delete`, `PATCH /api/admin/settings` |

> **Admin Rate Limiting & Lockout Scope**: **ALL** mutating/action `/api/admin/*` routes — including `POST /api/admin/maintenance/janitor` **regardless of `dry_run`** and `POST /api/admin/notifications/test` — are guarded by `authLimiter` (15 req/min). All step-up-protected admin routes share the unified **`twoFAUserScope`** per-user failure lockout alongside account security mutations (only step-up verification is bypassed for `POST /api/admin/maintenance/janitor` with `dry_run: true`).
