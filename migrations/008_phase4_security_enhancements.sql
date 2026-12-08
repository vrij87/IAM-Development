-- Phase 4+ Advanced Security Enhancements: DPoP, WebAuthn (FIDO2), PATs, Step-Up Max-Age, and Dual Control

ALTER TABLE client_policies
    ADD COLUMN IF NOT EXISTS require_dpop BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE user_sessions
    ADD COLUMN IF NOT EXISTS auth_time TIMESTAMPTZ NOT NULL DEFAULT NOW();

ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS dpop_jkt TEXT NOT NULL DEFAULT '';

ALTER TABLE authentication_challenges
    DROP CONSTRAINT IF EXISTS authentication_challenges_challenge_type_check;

ALTER TABLE authentication_challenges
    ADD CONSTRAINT authentication_challenges_challenge_type_check
    CHECK (challenge_type IN (
        'mfa', 'password_reset', 'email_verification',
        'social_state', 'social_code', 'authorization_code',
        'webauthn_register', 'webauthn_auth'
    ));

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   TEXT NOT NULL UNIQUE,
    public_key_cose JSONB NOT NULL,
    algorithm       INTEGER NOT NULL,
    sign_count      BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    aaguid          TEXT NOT NULL DEFAULT '',
    transports      TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state    BOOLEAN NOT NULL DEFAULT FALSE,
    label           TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS personal_access_tokens (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id    UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scopes       TEXT[] NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pat_user ON personal_access_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_pat_expires ON personal_access_tokens(expires_at) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS admin_approval_requests (
    id           UUID PRIMARY KEY,
    action       TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by  TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'consumed', 'rejected', 'expired')) DEFAULT 'pending',
    reason       TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ NOT NULL,
    approved_at  TIMESTAMPTZ,
    consumed_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_approvals_status ON admin_approval_requests(status, expires_at);
