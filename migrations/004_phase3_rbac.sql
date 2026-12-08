-- Phase 3: Organization RBAC, Fine-Grained Permissions, Groups, Client Roles, and Audit Logs

CREATE TABLE IF NOT EXISTS permissions (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    resource    TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS roles (
    id             UUID PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    description    TEXT NOT NULL DEFAULT '',
    application_id UUID REFERENCES applications(id) ON DELETE CASCADE,
    is_system      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_roles_app ON roles(application_id);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id    UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_by TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, role_id)
);

CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles(user_id);

CREATE TABLE IF NOT EXISTS groups (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS group_memberships (
    group_id   UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_by   TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_group_memberships_user ON group_memberships(user_id);

CREATE TABLE IF NOT EXISTS group_roles (
    group_id    UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    role_id     UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_by TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (group_id, role_id)
);

CREATE TABLE IF NOT EXISTS client_roles (
    client_uuid UUID NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    role_id     UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_by TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (client_uuid, role_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id          UUID PRIMARY KEY,
    actor       TEXT NOT NULL,
    actor_type  TEXT NOT NULL DEFAULT 'admin',
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id   TEXT NOT NULL DEFAULT '',
    details     JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action, created_at DESC);

-- Seed system IAM permissions and org:admin role idempotently
INSERT INTO permissions (id, name, description, resource, action) VALUES
    ('10000000-0000-4000-8000-000000000001', 'iam:admin',         'Full administrative access across IAM',           'iam',         '*'),
    ('10000000-0000-4000-8000-000000000002', 'iam:users:read',    'Read organization users and sessions',            'iam:users',   'read'),
    ('10000000-0000-4000-8000-000000000003', 'iam:users:write',   'Create/suspend users, invites, and MFA resets',   'iam:users',   'write'),
    ('10000000-0000-4000-8000-000000000004', 'iam:clients:read',  'List clients and secret metadata',                'iam:clients', 'read'),
    ('10000000-0000-4000-8000-000000000005', 'iam:clients:write', 'Register, update, rotate, and disable clients',   'iam:clients', 'write'),
    ('10000000-0000-4000-8000-000000000006', 'iam:roles:read',    'List roles, permissions, and groups',             'iam:roles',   'read'),
    ('10000000-0000-4000-8000-000000000007', 'iam:roles:write',   'Manage roles, permissions, groups, assignments',  'iam:roles',   'write'),
    ('10000000-0000-4000-8000-000000000008', 'iam:keys:write',    'Rotate asymmetric JWT signing keys',              'iam:keys',    'write'),
    ('10000000-0000-4000-8000-000000000009', 'iam:audit:read',    'Query security audit logs',                       'iam:audit',   'read'),
    ('10000000-0000-4000-8000-000000000010', 'iam:outbox:write',  'Inspect and requeue dead-letter outbox events',   'iam:outbox',  'write')
ON CONFLICT (name) DO NOTHING;

INSERT INTO roles (id, name, description, application_id, is_system) VALUES
    ('20000000-0000-4000-8000-000000000001', 'org:admin', 'Organization IAM super administrator', NULL, TRUE)
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id) VALUES
    ('20000000-0000-4000-8000-000000000001', '10000000-0000-4000-8000-000000000001')
ON CONFLICT DO NOTHING;
