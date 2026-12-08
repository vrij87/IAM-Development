-- Phase 2: Advanced Authentication (TOTP/WebAuthn MFA, Recovery Codes, Challenges, Social Login, Outbox)

CREATE TABLE IF NOT EXISTS user_mfa_methods (
    id                UUID PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    method_type       TEXT NOT NULL CHECK (method_type IN ('totp', 'webauthn')),
    label             TEXT NOT NULL DEFAULT '',
    credential_id     TEXT NOT NULL DEFAULT '',
    encrypted_secret  TEXT NOT NULL,
    key_version       INTEGER NOT NULL DEFAULT 1,
    status            TEXT NOT NULL CHECK (status IN ('pending', 'active', 'disabled')) DEFAULT 'pending',
    last_used_step    BIGINT NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    confirmed_at      TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- At most one TOTP method per user, while allowing multiple WebAuthn passkeys/security keys.
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_mfa_totp ON user_mfa_methods(user_id) WHERE method_type = 'totp';
CREATE INDEX IF NOT EXISTS idx_user_mfa_user ON user_mfa_methods(user_id);

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id          UUID PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, code_hash)
);

CREATE INDEX IF NOT EXISTS idx_recovery_codes_active ON user_recovery_codes(user_id, code_hash) WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS authentication_challenges (
    id                    UUID PRIMARY KEY,
    challenge_type        TEXT NOT NULL CHECK (challenge_type IN ('mfa', 'password_reset', 'email_verification', 'social_state', 'social_code', 'authorization_code')),
    token_hash            TEXT NOT NULL UNIQUE,
    user_id               UUID REFERENCES users(id) ON DELETE CASCADE,
    client_uuid           UUID REFERENCES oauth_clients(id) ON DELETE CASCADE,
    provider              TEXT NOT NULL DEFAULT '',
    nonce                 TEXT NOT NULL DEFAULT '',
    code_verifier_enc     TEXT NOT NULL DEFAULT '',
    code_challenge        TEXT NOT NULL DEFAULT '',
    code_challenge_method TEXT NOT NULL DEFAULT '',
    redirect_uri          TEXT NOT NULL DEFAULT '',
    response_mode         TEXT NOT NULL DEFAULT 'json',
    scopes                TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ip_address         TEXT NOT NULL DEFAULT '',
    user_agent         TEXT NOT NULL DEFAULT '',
    attempts           INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts       INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
    expires_at         TIMESTAMPTZ NOT NULL,
    consumed_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (challenge_type <> 'social_state' OR provider <> '')
);

CREATE INDEX IF NOT EXISTS idx_auth_challenges_active_user ON authentication_challenges(user_id, challenge_type) WHERE consumed_at IS NULL AND user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_auth_challenges_expires ON authentication_challenges(expires_at);

CREATE TABLE IF NOT EXISTS identity_providers (
    id                       UUID PRIMARY KEY,
    name                     TEXT NOT NULL UNIQUE,
    issuer_url               TEXT NOT NULL DEFAULT '',
    auth_url                 TEXT NOT NULL DEFAULT '',
    token_url                TEXT NOT NULL DEFAULT '',
    userinfo_url             TEXT NOT NULL DEFAULT '',
    jwks_url                 TEXT NOT NULL DEFAULT '',
    client_id                TEXT NOT NULL DEFAULT '',
    encrypted_client_secret  TEXT NOT NULL DEFAULT '',
    redirect_url             TEXT NOT NULL DEFAULT '',
    scopes                   TEXT[] NOT NULL DEFAULT ARRAY['openid', 'profile', 'email']::TEXT[],
    status                   TEXT NOT NULL CHECK (status IN ('active', 'disabled')) DEFAULT 'active',
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS external_identities (
    id                UUID PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider          TEXT NOT NULL REFERENCES identity_providers(name),
    provider_subject  TEXT NOT NULL,
    email             TEXT NOT NULL DEFAULT '',
    email_verified    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, provider_subject),
    UNIQUE (user_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_external_identities_user ON external_identities(user_id);

CREATE TABLE IF NOT EXISTS outbox_events (
    id             UUID PRIMARY KEY,
    event_type     TEXT NOT NULL,
    aggregate_id   TEXT NOT NULL,
    payload        JSONB NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('pending', 'published', 'dead_letter')) DEFAULT 'pending',
    locked_until   TIMESTAMPTZ,
    next_retry_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at   TIMESTAMPTZ,
    attempts       INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_events(next_retry_at, created_at) WHERE status = 'pending';

-- Least-privilege client default scopes & session AMR claims
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS default_scopes TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS amr TEXT[] NOT NULL DEFAULT ARRAY['pwd']::TEXT[];
