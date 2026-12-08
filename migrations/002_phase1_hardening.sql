-- Phase 1 Hardening: Registration invites & schema migration tracking

CREATE TABLE IF NOT EXISTS registration_invites (
    id                UUID PRIMARY KEY,
    normalized_email  TEXT NOT NULL,
    token_hash        TEXT NOT NULL UNIQUE,
    invited_by        TEXT NOT NULL DEFAULT 'admin',
    expires_at        TIMESTAMPTZ NOT NULL,
    used_at           TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_registration_invites_email ON registration_invites(normalized_email);
CREATE INDEX IF NOT EXISTS idx_registration_invites_expires ON registration_invites(expires_at);
