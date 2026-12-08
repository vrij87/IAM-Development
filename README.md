# Identity & Token Service (`identity-service`)

Standalone, self-hosted Identity and Access Management (IAM) platform built in Go as a modular monolith with PostgreSQL, Redis, Kafka (transactional outbox), and asymmetric JWT + opaque refresh token security.

## Implemented Capabilities

### Phase 1 — Core Identity & Token Engine
- **Multi-Application Client Registry**: Confidential (`crm-web`, `trading-api`) and public (`mobile-app`) clients, strict `auth_method` enforcement (`client_secret_basic`, `client_secret_post`, `none`), domain-separated HMAC-SHA256 hashed secrets, secret rotation history, redirect URI & grant validation, per-client rate limits, and enable/disable lifecycle.
- **User Identity & Hardened Auth**: Strict bare-email normalization, Argon2id password hashing with bounded concurrency semaphore, `registration.mode` (`admin_only` | `invite` | `open`), constant-time anti-enumeration login, multi-key rate limiting + progressive account lockout, and status-oracle prevention.
- **Asymmetric JWTs & Key Rotation**: RS256 / ES256 signed JWTs with `kid` headers, `GET /.well-known/jwks.json`, AES-256-GCM encrypted private signing keys stored outside PostgreSQL (`./keys` via `pkg/jwt.KeyProvider`), and zero-downtime key rotation with automated grace-key retirement.
- **Opaque Refresh Token Rotation & Reuse Detection**: 256-bit cryptographically random tokens stored hashed in PostgreSQL, single-transaction `FOR UPDATE` rotation with **reuse/replay detection** (revoking the entire family + session), and configurable `allow_refresh_rotation`.
- **Session Management, Revocation & Isolated Admin Listener**: Public API (`:8080`) separated from internal Admin API (`127.0.0.1:8081` with optional mTLS), Redis revocation cache (`JTI`, session, and `user_revoked_after`), client-ownership-enforced `/v1/token/revoke`, `/readyz` readiness checks, and embedded SQL migrations.

### Phase 2 — Advanced Authentication
- **TOTP MFA & Single-Use Recovery Codes**: RFC 6238 TOTP enrollment (`POST /v1/auth/mfa/enroll`, `/confirm`), AES-256-GCM encrypted TOTP seeds bound to `user_id`, 30s-step replay protection, hashed recovery codes + regeneration, and step-up MFA challenge tokens (`POST /v1/auth/mfa/verify`) with per-challenge attempt limits.
- **Authentication Policies**: Client-level `require_mfa` enforcement across password and social login flows.
- **Password Recovery & Email Verification**: Uniform `202` `forgot` endpoint, single-use opaque reset/verification challenges, immediate session & JWT invalidation on password reset.
- **Social Login (OIDC)**: `IdentityProvider` abstraction + `OIDCProvider` (JWKS ID token + `nonce` + UserInfo verification), CSRF `state` validation, stable `(provider, sub)` identity storage (`external_identities`), and explicit account linking (`/v1/users/me/identities`).
- **Kafka Transactional Outbox & Worker**: Versioned events (`user.registered.v1`, `user.mfa_enabled.v1`, `user.password_reset_requested.v1`, `user.password_changed.v1`, `user.login_succeeded.v1`, `user.login_failed.v1`, `user.session_revoked.v1`, `client.secret_rotated.v1`) persisted in `outbox_events` and delivered by `cmd/worker`.

### Phase 3 — Multi-Tenant RBAC, ABAC & Audit Integrity
- **Permissions, Roles & Groups**: Explicit `allow` / `deny` (deny-overrides-allow) permission grants, app-scoped / tenant-scoped / global roles (`/v1/admin/roles`), user groups (`/v1/admin/groups`), and M2M client role assignments.
- **Multi-Tenancy & ABAC Engine**: Isolated `tenants` (`/v1/admin/tenants`), per-user custom attributes (`/v1/admin/users/{id}/attributes`), bounded-depth attribute policy evaluator (`/v1/admin/policies`), and live authorization evaluation via `POST /v1/authz/check` (single + batch checks with optional `require_mfa` & `enforce_scope`).
- **Tamper-Evident Hash-Chained Audit Logs**: SHA-256 hash chain across admin/security events (`GET /v1/admin/audit-logs/verify`) and JWS-signed cryptographic checkpoints (`POST /v1/admin/audit-logs/anchor`).

### Phase 4 — Advanced Phishing-Resistant & Sender-Constrained Security
- **Passkeys / WebAuthn (FIDO2)**: Credential registration and passwordless login (`/v1/auth/webauthn/*`, `/v1/users/me/passkeys`) supporting `ES256`, `EdDSA`, and `RS256` with sign-count cloning detection.
- **Sender-Constrained Tokens (DPoP, RFC 9449)**: Per-client `require_dpop` enforcement, `cnf.jkt` thumbprint binding on access and refresh tokens, JTI replay prevention, and `ath` access-token hash verification.
- **Step-Up MFA & Dual Control**: Fresh MFA assurance (`POST /v1/auth/step-up`, `admin.step_up_max_age`) and optional two-person approval (`admin.require_dual_control`, `POST /v1/admin/approvals`, `X-Admin-Approval-ID`) with strict requester/approver separation on destructive admin routes (`key.rotate`, `client.disable`, `user.super_role_revoke`).
- **Scoped Expiring PATs**: Max-TTL-enforced Personal Access Tokens (`POST /v1/users/me/tokens`) accepted on `POST /v1/authz/check` and strictly blocked from `/v1/admin/*`.

### Interoperability & App Integration
- **Standard OAuth 2.1 / OIDC Redirect Flow**: `GET /.well-known/openid-configuration`, `GET /authorize` (server-rendered login + TOTP/Passkey MFA flow with `S256` PKCE & signed ephemeral login cookie), `POST /v1/oauth/token`, and `GET/POST /userinfo`.
- **Gateway Compatibility (RFC 7662 & RFC 7009)**: `/v1/oauth/token`, `/v1/token/introspect`, and `/v1/token/revoke` all accept both `application/x-www-form-urlencoded` and `application/json`.
- **Strict Public-Only CORS Allowlist**: Explicit `cors.allowed_origins` (never `*`, HTTPS required in `prod`) on the public listener only (`adminMux` never emits CORS headers).
- **BFF vs. Hosted `/authorize`**:
  - Use **`GET /authorize`** when connecting standard OIDC libraries (`Auth.js` / `NextAuth`, `oidc-client-ts`, `Spring Security`, `AppAuth`).
  - Use **headless JSON APIs** (`POST /v1/auth/login`, `POST /v1/oauth/authorize`) behind a **Backend-for-Frontend (BFF)** when rendering custom UIs so SPAs keep `refresh_token` in `HttpOnly; Secure; SameSite=Strict` cookies on your own backend rather than `localStorage`.

## Minimal Token-Verification Contract (Backend APIs & Microservices)

Any backend service verifying access tokens from `identity-service` should follow these 3 rules:

1. **Validate JWT Signature, Claims & Audience**:
   Discover keys via `GET /.well-known/openid-configuration` → `jwks_uri` (`GET /.well-known/jwks.json`), verify `RS256`/`ES256` signature by `kid`, and assert `iss`, `exp`/`nbf`, and your service's own resource `aud`.
2. **Enforce DPoP Binding When Present**:
   If the JWT contains `cnf.jkt`, require `Authorization: DPoP <token>` + a matching `DPoP` proof header (`htm`, `htu`, `ath`, unique `jti`, matching JWK thumbprint) — or reject plain `Bearer` replay.
3. **Check Live Authorization & Revocation When Needed**:
   When `permissions_omitted: true` appears in the JWT or an operation needs live revocation/ABAC/MFA verification, call `POST /v1/authz/check` (with the user/PAT token) or `POST /v1/token/introspect` (authenticated with your service's `client_id` + `client_secret`).

### Enforce Resource Audience Isolation Per App
- Always register each website/service client with explicit `allowed_audiences` (for example, `["shop-api"]` or `["billing-api"]`), never empty.
- Only admin console clients should include `"iam-admin"` (or `"iam"`), ensuring tokens issued for one app cannot be replayed against another backend or `/v1/admin/*`.

## Production Deployment & Ops Hardening

Use [`configs/config.prod.example.yaml`](configs/config.prod.example.yaml) as a starting template (`environment: "prod"` enforces fail-closed validation):
- **Reverse Proxy CIDRs**: Set `server.trusted_proxies` (`IAM_TRUSTED_PROXIES`) to your exact Nginx/ALB/Envoy/Cloudflare CIDRs so rate limits and account lockouts evaluate real client IPs from `X-Forwarded-For`.
- **SMTP Email Delivery**: Set `email.enabled: true` (`IAM_EMAIL_ENABLED=true`) and configure SMTP credentials so verification (`require_verified_email`), invites, and password resets reach users instead of `LogEmailSender`.
- **Database TLS, Redis & Separate Secrets**: Require PostgreSQL TLS (`sslmode=require` — `sslmode=disable` is rejected in `prod`), enable Redis with a strong `IAM_REDIS_PASSWORD`, inject 4 **distinct** 256-bit hex secrets via your KMS/Vault (`IAM_TOKEN_HMAC_KEY`, `IAM_KEY_ENCRYPTION_KEY`, `IAM_MFA_ENCRYPTION_KEY`, `IAM_STATE_ENCRYPTION_KEY`), and set `admin.disable_bootstrap_secret: true` once initial `org:admin` / `iamctl` onboarding is complete.

## Running Locally

### Option 1: Docker Compose (PostgreSQL + Redis + Redpanda/Kafka + API + Worker)
```powershell
cd deployments
docker compose up --build
```

### Option 2: Local Development (In-Memory Store, no external DB required)
```powershell
cd identity-service
$env:IAM_STORAGE = "memory"
go run ./cmd/api
```
- Public Listener: `http://localhost:8080`
- Admin Listener: `http://127.0.0.1:8081`

### Declarative App Onboarding (`iamctl`)
Provision a tenant, OAuth 2.1 client (`allowed_audiences`, `redirect_uris`, `require_mfa`, `require_dpop`), permissions, roles, groups, and initial `org:admin` user idempotently from YAML, and generate a ready-to-paste `.env` snippet:
```powershell
cd identity-service
$env:IAM_ADMIN_SECRET = "dev-bootstrap-admin-secret-change-me"
$env:ACME_ADMIN_PASSWORD = "ChangeMe!StrongPass123"
go run ./cmd/iamctl apply -f ./configs/app.example.yaml --public-url http://localhost:8080
```
Flags:
- `--dry-run`: preview planned creates/updates without mutating state
- `--rotate-secret`: rotate an existing confidential client's secret
- `--env-out .env.iam` / `--format env` / `--format json`

### Running Tests & Security Checks
```powershell
cd identity-service
go vet ./...
go test -v ./...

# Native Go fuzz smoke tests (XFF, JWT/DPoP, WebAuthn CBOR, ABAC evaluator)
go test ./pkg/middleware -run=^$ -fuzz=FuzzResolveClientIP -fuzztime=5s
go test ./pkg/jwt -run=^$ -fuzz=FuzzVerifyAccessToken -fuzztime=5s
go test ./pkg/jwt -run=^$ -fuzz=FuzzVerifyDPoPProof -fuzztime=5s
go test ./internal/webauthn -run=^$ -fuzz=FuzzWebAuthnCBORAndVerifier -fuzztime=5s
go test ./internal/rbac -run=^$ -fuzz=FuzzABACCondition -fuzztime=5s

# Vulnerability scan
govulncheck ./...
```
*(To include live PostgreSQL integration tests, set `IAM_TEST_POSTGRES_DSN`.)*
