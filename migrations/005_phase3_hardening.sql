-- Phase 3 Hardening: Explicit Deny Rules on role_permissions + Tamper-Evident Hash-Chained Audit Logs

ALTER TABLE role_permissions
    ADD COLUMN IF NOT EXISTS effect TEXT NOT NULL DEFAULT 'allow';

CREATE INDEX IF NOT EXISTS idx_role_permissions_effect ON role_permissions(role_id, effect);

ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS entry_hash TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_audit_logs_target ON audit_logs(target_type, target_id, created_at DESC);
