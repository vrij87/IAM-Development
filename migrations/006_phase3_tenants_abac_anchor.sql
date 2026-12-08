-- Phase 3 Hardening & Priority 4: Multi-Tenant Isolation & Attribute-Based Access Control (ABAC)

CREATE TABLE IF NOT EXISTS tenants (
    id          UUID PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('active', 'disabled')) DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO tenants (id, slug, name, status) VALUES
    ('00000000-0000-4000-8000-000000000001', 'default', 'Default Organization Tenant', 'active')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL REFERENCES tenants(id) DEFAULT '00000000-0000-4000-8000-000000000001';

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS attributes JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);

ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL REFERENCES tenants(id) DEFAULT '00000000-0000-4000-8000-000000000001';

CREATE INDEX IF NOT EXISTS idx_applications_tenant ON applications(tenant_id);

ALTER TABLE roles
    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE DEFAULT '00000000-0000-4000-8000-000000000001';

CREATE INDEX IF NOT EXISTS idx_roles_tenant ON roles(tenant_id);

ALTER TABLE groups
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE DEFAULT '00000000-0000-4000-8000-000000000001';

CREATE INDEX IF NOT EXISTS idx_groups_tenant ON groups(tenant_id);

CREATE TABLE IF NOT EXISTS abac_policies (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE DEFAULT '00000000-0000-4000-8000-000000000001',
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    effect      TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    permission  TEXT NOT NULL,
    priority    INTEGER NOT NULL DEFAULT 100,
    condition   JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS idx_abac_policies_tenant_perm ON abac_policies(tenant_id, permission, enabled);
