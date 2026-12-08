-- Client policy option for verified-email enforcement before token/auth-code issuance

ALTER TABLE client_policies
    ADD COLUMN IF NOT EXISTS require_verified_email BOOLEAN NOT NULL DEFAULT FALSE;
