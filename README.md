# Identity & Token Service (`identity-service`)

[![CI](https://github.com/vrij87/IAM-Development/actions/workflows/ci.yml/badge.svg)](https://github.com/vrij87/IAM-Development/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.25](https://img.shields.io/badge/Go-1.25-00ADD8.svg)](go.mod)

Standalone, self-hosted **Identity & Access Management (IAM)** platform in Go built as a modular monolith with **OAuth 2.1 / OIDC**, **Passkeys (WebAuthn)**, **DPoP (RFC 9449)**, **TOTP MFA**, **Multi-Tenant RBAC + ABAC**, **Hash-Chained Audit Logs**, **PostgreSQL**, **Redis**, **Kafka Outbox**, and **`iamctl`** declarative app onboarding.

---

## Table of Contents

- [Quickstart (5 Minutes)](#quickstart-5-minutes)
- [Onboard Your App or Website (`iamctl`)](#onboard-your-app-or-website-iamctl)
- [Architecture & Key Endpoints](#architecture--key-endpoints)
- [Implementing Roles & Tasks in Your App](#implementing-roles--tasks-in-your-app)
- [Minimal Token-Verification Contract](#minimal-token-verification-contract)
- [Implemented Capabilities](#implemented-capabilities)
- [Production Deployment & Hardening](#production-deployment--hardening)
- [Testing, Fuzzing & Vulnerability Scans](#testing-fuzzing--vulnerability-scans)
- [License](#license)

---

## Quickstart (5 Minutes)

### Option 1: Docker Compose (PostgreSQL + Redis + Redpanda/Kafka + API + Worker)
```powershell
git clone https://github.com/vrij87/IAM-Development.git
cd IAM-Development/deployments
docker compose up --build
```

### Option 2: Local Development (In-Memory Store — zero external dependencies)
```powershell
git clone https://github.com/vrij87/IAM-Development.git
cd IAM-Development
$env:IAM_STORAGE = "memory"
go run ./cmd/api
```

- **Public Listener**: `http://localhost:8080`
- **Admin Listener** (isolated loopback/mTLS plane): `http://127.0.0.1:8081`
- **OIDC Discovery**: `http://localhost:8080/.well-known/openid-configuration`
- **JWKS**: `http://localhost:8080/.well-known/jwks.json`
- **OpenAPI Spec**: [`api/openapi/openapi.yaml`](api/openapi/openapi.yaml)

---

## Onboard Your App or Website (`iamctl`)

Instead of chaining `/v1/admin/*` API calls by hand, define your tenant, OAuth 2.1 client, permissions, roles, groups, and initial `org:admin` in one YAML file (see [`configs/app.example.yaml`](configs/app.example.yaml)):

```powershell
$env:IAM_ADMIN_SECRET = "dev-bootstrap-admin-secret-change-me"
$env:ACME_ADMIN_PASSWORD = "ChangeMe!StrongPass123"

go run ./cmd/iamctl apply -f ./configs/app.example.yaml --public-url http://localhost:8080
```

`iamctl apply` is **idempotent** (safe to re-run in CI/CD) and prints a ready-to-paste `.env` snippet for NextAuth/Auth.js, `oidc-client-ts`, Spring Security, AppAuth, or custom backends:

```dotenv
IAM_ISSUER=https://identity.internal
IAM_CLIENT_ID=acme-web
IAM_CLIENT_SECRET=iam_cs_...
IAM_JWKS_URL=https://identity.internal/.well-known/jwks.json
```

Useful CLI flags:
- `--dry-run` — preview `created` / `updated` / `unchanged` actions without mutating server state
- `--rotate-secret` — rotate an existing confidential client's secret
- `--env-out .env.iam` — write `.env` output directly (preserving existing secrets on unchanged re-runs)
- `--format text | env | json` — choose human summary, shell-ready `.env`, or JSON output
- `go run ./cmd/iamctl init -out my-app.yaml` & `go run ./cmd/iamctl validate -f my-app.yaml`

---

## Architecture & Key Endpoints

`identity-service` splits traffic cleanly across two HTTP listeners (`cmd/api`):

| Plane | Default Address | Purpose |
| :--- | :--- | :--- |
| **Public Listener** | `:8080` | OIDC discovery, hosted `/authorize`, OAuth 2.1 tokens, login/MFA/WebAuthn, user self-service, `/v1/authz/check`, `/healthz`, `/readyz` |
| **Admin Listener** | `127.0.0.1:8081` | Tenants, clients, users, roles/permissions/groups/ABAC, audit verification, signing key rotation, approvals, outbox DLQ, `/metrics` |

### Selected Public Endpoints (`:8080`)
- `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json` — OIDC discovery & public signing keys
- `GET /authorize`, `POST /authorize` — browser OAuth 2.1 Authorization Code + `S256` PKCE flow (HTML login/MFA form + `302` redirect)
- `POST /v1/oauth/token` — `authorization_code`, `refresh_token`, `client_credentials` (JSON or `application/x-www-form-urlencoded`)
- `GET / POST /userinfo` — OIDC UserInfo (`openid`, `profile`, `email`)
- `POST /v1/auth/register`, `POST /v1/auth/login`, `POST /v1/auth/refresh`, `POST /v1/auth/logout`, `POST /v1/auth/logout-all`
- `POST /v1/auth/mfa/enroll`, `/confirm`, `/verify`, `/disable` — RFC 6238 TOTP & single-use recovery codes
- `POST /v1/auth/webauthn/register/*`, `POST /v1/auth/webauthn/login/*` — FIDO2 Passkeys
- `POST /v1/auth/step-up` — fresh MFA assurance token for sensitive operations
- `POST /v1/token/client-credentials`, `POST /v1/token/introspect` (RFC 7662), `POST /v1/token/revoke` (RFC 7009) — JSON & `application/x-www-form-urlencoded`
- `POST /v1/authz/check` — live single/batch RBAC + ABAC + MFA + scope evaluation
- `POST / GET / DELETE /v1/users/me/tokens` — scoped, max-TTL Personal Access Tokens (`iam_pat_*`)

### Admin Endpoints (`127.0.0.1:8081`)
Authenticated via `org:admin` / `iam:*` Bearer JWT (`aud` containing `iam-admin` or `iam`) or bootstrap `X-Admin-Secret` (optional mTLS):
- `/v1/admin/tenants`, `/v1/admin/clients`, `/v1/admin/users`, `/v1/admin/invites`
- `/v1/admin/permissions`, `/v1/admin/roles`, `/v1/admin/groups`, `/v1/admin/policies`, `/v1/admin/users/{id}/attributes`
- `/v1/admin/keys`, `POST /v1/admin/keys/rotate`, `/v1/admin/approvals`, `/v1/admin/approvals/{id}/approve`
- `GET /v1/admin/audit-logs`, `/verify`, `POST /v1/admin/audit-logs/anchor`

---

## Implementing Roles & Tasks in Your App

1. **Choose Hosted Redirect vs. BFF Pattern**:
   - **Standard Websites / OIDC Libraries (`Auth.js` / `NextAuth`, `oidc-client-ts`, `Spring Security`, `AppAuth`)**: Point your client at `GET /authorize` using `IAM_ISSUER`, `IAM_CLIENT_ID`, `IAM_CLIENT_SECRET`, and `IAM_JWKS_URL`.
   - **Custom Login UIs / SPAs (React, Next.js, Vue)**: Keep `refresh_token` in an `HttpOnly; Secure; SameSite=Strict` cookie inside your **Backend-for-Frontend (BFF)** calling `POST /v1/auth/login` or `POST /v1/oauth/authorize`, or configure `cors.allowed_origins` for PKCE SPAs.
2. **Model Roles & Tasks**:
   - Define tasks as `permissions` (e.g., `task:assign`, `payroll:approve`, `order:create`) and user personas as `roles` (e.g., `boss`, `employer`, `customer`, `org:admin`), plus optional ABAC `policies` by department/IP/tenant.
3. **Authorize Requests**:
   - Check `GET /v1/users/me/authorization` to toggle UI navigation/actions, or call `POST /v1/authz/check` in your backend routes.

---

## Minimal Token-Verification Contract

Any backend service or microservice verifying access tokens from `identity-service` should enforce these **3 rules**:

1. **Validate JWT Signature, Claims & Audience**:
   Discover keys via `GET /.well-known/openid-configuration` → `jwks_uri` (`GET /.well-known/jwks.json`), verify `RS256`/`ES256` signature by `kid`, and assert `iss`, `exp`/`nbf`, and your service's own resource `aud`.
2. **Enforce DPoP Binding When Present**:
   If the JWT contains `cnf.jkt`, require `Authorization: DPoP <token>` + a valid `DPoP` proof header (`htm`, `htu`, `ath`, unique `jti`, matching JWK thumbprint) — reject plain `Bearer` replay.
3. **Check Live Authorization & Revocation When Needed**:
   When `permissions_omitted: true` appears in the JWT or an operation needs live revocation/ABAC/MFA assurance, call `POST /v1/authz/check` (with the caller's token) or `POST /v1/token/introspect` (authenticated with your service's `client_id` + `client_secret`).

### Enforce Resource Audience Isolation Per App
- Always register every app/website client with explicit `allowed_audiences` (for example `["shop-api"]`), never empty.
- Only admin console clients should include `"iam-admin"` (or `"iam"`), ensuring tokens issued for one app cannot be replayed against another service or `/v1/admin/*`.

---

## Implemented Capabilities

### Phase 1 — Core Identity & Token Engine
- Multi-application client registry (`confidential` & `public`), strict `auth_method` enforcement (`client_secret_basic`, `client_secret_post`, `none`), domain-separated HMAC-SHA256 secret hashing, rotation history, redirect URI/grant/scope checks, and per-client rate limits.
- Bare-email normalization, bounded-concurrency Argon2id password hashing, `admin_only | invite | open` registration modes, constant-time anti-enumeration login, rate limiting + progressive lockout.
- Asymmetric `RS256` / `ES256` JWTs with `kid`, encrypted key storage outside PostgreSQL (`pkg/jwt.KeyProvider`), zero-downtime key rotation, and refresh token `FOR UPDATE` rotation with reuse/replay family revocation.
- Public (`:8080`) and isolated Admin (`127.0.0.1:8081`) listener separation, Redis revocation cache, `/readyz` probe, and embedded SQL migrations (`migrations/`).

### Phase 2 — Advanced Authentication & Outbox
- TOTP MFA (`POST /v1/auth/mfa/*`), AES-256-GCM encrypted seeds bound to `user_id`, single-use recovery codes, and per-client `require_mfa`.
- Password reset and email verification challenges (immediately invalidating sessions/JWTs on password reset).
- OIDC social login + explicit account linking (`/v1/users/me/identities`).
- Kafka transactional outbox (`outbox_events`) and relay worker (`cmd/worker`).

### Phase 3 — Multi-Tenant RBAC, ABAC & Audit Integrity
- Explicit `allow` / `deny` (deny-overrides-allow) permissions, app/tenant/global roles, groups, and M2M client roles.
- Multi-tenant isolation, per-user attributes, bounded-depth ABAC policy engine (`internal/rbac/abac.go`), and live `POST /v1/authz/check` single + batch checks.
- Tamper-evident SHA-256 hash-chained audit logs (`GET /v1/admin/audit-logs/verify`) and JWS-signed audit anchors (`POST /v1/admin/audit-logs/anchor`).

### Phase 4 — Phishing-Resistant & Sender-Constrained Security
- **Passkeys / WebAuthn (FIDO2)** (`ES256`, `EdDSA`, `RS256`) with hardened CBOR parser and sign-count cloning checks.
- **Sender-Constrained Tokens (DPoP, RFC 9449)** with `require_dpop`, `cnf.jkt` binding, `ath` validation, and JTI replay prevention.
- **Step-Up MFA & Dual Control** (`POST /v1/auth/step-up`, `POST /v1/admin/approvals`, strict requester/approver separation) on destructive admin routes.
- **Scoped Expiring PATs** (`iam_pat_*`) blocked from `/v1/admin/*` and accepted on `POST /v1/authz/check`.

---

## Production Deployment & Hardening

Use [`configs/config.prod.example.yaml`](configs/config.prod.example.yaml) as a reference (`environment: "prod"` enforces fail-closed validation on startup):

1. **Reverse Proxy CIDRs**: Set `server.trusted_proxies` (`IAM_TRUSTED_PROXIES`) to your exact Nginx/ALB/Envoy/Cloudflare CIDRs so rate limits and lockouts evaluate real client IPs from `X-Forwarded-For`.
2. **SMTP Email Delivery**: Set `email.enabled: true` (`IAM_EMAIL_ENABLED=true`) and configure SMTP credentials so verification (`require_verified_email`), invites, and password resets reach users instead of `LogEmailSender`.
3. **Database TLS, Redis & KMS Secrets**: Require PostgreSQL TLS (`sslmode=require` — `sslmode=disable` is rejected when `environment: "prod"`), enable Redis with `IAM_REDIS_PASSWORD`, and inject 4 **distinct** 256-bit hex keys from KMS/Vault:
   - `IAM_TOKEN_HMAC_KEY`
   - `IAM_KEY_ENCRYPTION_KEY`
   - `IAM_MFA_ENCRYPTION_KEY`
   - `IAM_STATE_ENCRYPTION_KEY`
4. **Lock Down Admin Plane**: Enable TLS/mTLS on `admin.tls`, enable `admin.require_dual_control: true`, and set `admin.disable_bootstrap_secret: true` after initial setup.
5. **Public-Only CORS Allowlist**: List explicit `https://` origins in `cors.allowed_origins` (wildcards are forbidden; CORS is never enabled on `adminMux`).

---

## Testing, Fuzzing & Vulnerability Scans

```powershell
go vet ./...
go test -race -count=1 ./...

# Native Go fuzz smoke tests (XFF, JWT/DPoP, WebAuthn CBOR, ABAC evaluator)
go test ./pkg/middleware -run=^$ -fuzz=FuzzResolveClientIP -fuzztime=5s
go test ./pkg/jwt -run=^$ -fuzz=FuzzVerifyAccessToken -fuzztime=5s
go test ./pkg/jwt -run=^$ -fuzz=FuzzVerifyDPoPProof -fuzztime=5s
go test ./internal/webauthn -run=^$ -fuzz=FuzzWebAuthnCBORAndVerifier -fuzztime=5s
go test ./internal/rbac -run=^$ -fuzz=FuzzABACCondition -fuzztime=5s

# Vulnerability scan
govulncheck ./...
```

*(Note: Live PostgreSQL, Redis, and Kafka integration tests run in CI or locally when `IAM_TEST_POSTGRES_DSN`, `IAM_TEST_REDIS_ADDR`, and `IAM_TEST_KAFKA_BROKERS` are set. On Windows, `-race` requires CGO/`gcc`.)*

---

## License

MIT — see [`LICENSE`](LICENSE).
