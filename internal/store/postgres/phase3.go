package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/org/identity-service/internal/identity"
)

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (s *Store) CreatePermission(ctx context.Context, p identity.Permission) (identity.Permission, error) {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO permissions (id, name, description, resource, action, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		p.ID, p.Name, p.Description, p.Resource, p.Action, p.CreatedAt,
	)
	if isUniqueViolation(err) {
		return identity.Permission{}, identity.ErrAlreadyExists
	}
	return p, err
}

func (s *Store) GetPermissionByName(ctx context.Context, name string) (identity.Permission, error) {
	var p identity.Permission
	err := s.db.GetContext(ctx, &p, `SELECT id, name, description, resource, action, created_at FROM permissions WHERE name = $1`, name)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Permission{}, identity.ErrNotFound
	}
	return p, err
}

func (s *Store) ListPermissions(ctx context.Context) ([]identity.Permission, error) {
	var out []identity.Permission
	err := s.db.SelectContext(ctx, &out, `SELECT id, name, description, resource, action, created_at FROM permissions ORDER BY name`)
	return out, err
}

func (s *Store) DeletePermission(ctx context.Context, id string) error {
	var name string
	err := s.db.GetContext(ctx, &name, `SELECT name FROM permissions WHERE id = $1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrNotFound
	}
	if err != nil {
		return err
	}
	if strings.HasPrefix(id, "10000000-0000-4000-8000-") {
		return fmt.Errorf("%w: system permission %q cannot be deleted", identity.ErrValidation, name)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM permissions WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) CreateRole(ctx context.Context, r identity.Role, outbox *identity.OutboxEvent) (identity.Role, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.Role{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	r.CreatedAt = now
	r.UpdatedAt = now
	_, err = tx.ExecContext(ctx,
		`INSERT INTO roles (id, tenant_id, name, description, application_id, is_system, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		r.ID, r.TenantID, r.Name, r.Description, r.ApplicationID, r.IsSystem, now, now,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return identity.Role{}, identity.ErrAlreadyExists
		}
		return identity.Role{}, err
	}
	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return identity.Role{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return identity.Role{}, err
	}
	return r, nil
}

func (s *Store) hydrateRolePG(ctx context.Context, r identity.Role) (identity.Role, error) {
	type permRow struct {
		Name   string `db:"name"`
		Effect string `db:"effect"`
	}
	var rows []permRow
	if err := s.db.SelectContext(ctx, &rows,
		`SELECT p.name, rp.effect FROM permissions p
		 JOIN role_permissions rp ON rp.permission_id = p.id
		 WHERE rp.role_id = $1 ORDER BY p.name`,
		r.ID,
	); err != nil {
		return identity.Role{}, err
	}
	var allowed, denied []string
	for _, row := range rows {
		if strings.EqualFold(row.Effect, "deny") {
			denied = append(denied, row.Name)
		} else {
			allowed = append(allowed, row.Name)
		}
	}
	r.Permissions = allowed
	r.DeniedPermissions = denied
	return r, nil
}

func (s *Store) GetRoleByName(ctx context.Context, name string) (identity.Role, error) {
	var r identity.Role
	err := s.db.GetContext(ctx, &r,
		`SELECT id, tenant_id, name, description, application_id, is_system, created_at, updated_at FROM roles WHERE name = $1`,
		name,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Role{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.Role{}, err
	}
	return s.hydrateRolePG(ctx, r)
}

func (s *Store) GetRoleByID(ctx context.Context, id string) (identity.Role, error) {
	var r identity.Role
	err := s.db.GetContext(ctx, &r,
		`SELECT id, tenant_id, name, description, application_id, is_system, created_at, updated_at FROM roles WHERE id = $1`,
		id,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Role{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.Role{}, err
	}
	return s.hydrateRolePG(ctx, r)
}

func (s *Store) ListRoles(ctx context.Context) ([]identity.Role, error) {
	var rows []identity.Role
	if err := s.db.SelectContext(ctx, &rows, `SELECT id, tenant_id, name, description, application_id, is_system, created_at, updated_at FROM roles ORDER BY name`); err != nil {
		return nil, err
	}
	out := make([]identity.Role, 0, len(rows))
	for _, r := range rows {
		hr, err := s.hydrateRolePG(ctx, r)
		if err != nil {
			return nil, err
		}
		out = append(out, hr)
	}
	return out, nil
}

func (s *Store) UpdateRole(ctx context.Context, roleID, description string, applicationID *string) (identity.Role, error) {
	var isSys bool
	err := s.db.GetContext(ctx, &isSys, `SELECT is_system FROM roles WHERE id = $1`, roleID)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Role{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.Role{}, err
	}
	if isSys {
		return identity.Role{}, fmt.Errorf("%w: system role cannot be modified", identity.ErrValidation)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE roles SET description = $1, application_id = $2, updated_at = $3 WHERE id = $4`,
		description, applicationID, time.Now().UTC(), roleID,
	); err != nil {
		return identity.Role{}, err
	}
	return s.GetRoleByID(ctx, roleID)
}

func (s *Store) DeleteRole(ctx context.Context, id string) error {
	var isSys bool
	err := s.db.GetContext(ctx, &isSys, `SELECT is_system FROM roles WHERE id = $1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrNotFound
	}
	if err != nil {
		return err
	}
	if isSys {
		return fmt.Errorf("%w: system role cannot be deleted", identity.ErrValidation)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM roles WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) AttachPermissionsToRole(ctx context.Context, roleID string, permissionIDs []string) error {
	grants := make([]identity.RolePermissionGrant, 0, len(permissionIDs))
	for _, pid := range permissionIDs {
		grants = append(grants, identity.RolePermissionGrant{PermissionID: pid, Effect: "allow"})
	}
	return s.AttachPermissionGrantsToRole(ctx, roleID, grants)
}

func (s *Store) AttachPermissionGrantsToRole(ctx context.Context, roleID string, grants []identity.RolePermissionGrant) error {
	var isSys bool
	err := s.db.GetContext(ctx, &isSys, `SELECT is_system FROM roles WHERE id = $1`, roleID)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrNotFound
	}
	if err != nil {
		return err
	}
	if isSys {
		return fmt.Errorf("%w: system role permissions cannot be modified", identity.ErrValidation)
	}

	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	for _, g := range grants {
		eff := "allow"
		if strings.EqualFold(g.Effect, "deny") {
			eff = "deny"
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO role_permissions (role_id, permission_id, effect, created_at)
			 VALUES ($1,$2,$3,$4)
			 ON CONFLICT (role_id, permission_id) DO UPDATE SET effect = EXCLUDED.effect`,
			roleID, g.PermissionID, eff, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DetachPermissionFromRole(ctx context.Context, roleID, permissionID string) error {
	var isSys bool
	err := s.db.GetContext(ctx, &isSys, `SELECT is_system FROM roles WHERE id = $1`, roleID)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrNotFound
	}
	if err != nil {
		return err
	}
	if isSys {
		return fmt.Errorf("%w: system role permissions cannot be modified", identity.ErrValidation)
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2`, roleID, permissionID)
	return err
}

func (s *Store) AssignRoleToUser(ctx context.Context, assign identity.RoleAssignment, outbox *identity.OutboxEvent) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if assign.ID == "" {
		assign.ID = uuid.NewString()
	}
	if assign.CreatedAt.IsZero() {
		assign.CreatedAt = time.Now().UTC()
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_roles (id, user_id, role_id, granted_by, expires_at, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6)
		 ON CONFLICT (user_id, role_id) DO UPDATE SET granted_by = EXCLUDED.granted_by, expires_at = EXCLUDED.expires_at`,
		assign.ID, assign.UserID, assign.RoleID, assign.GrantedBy, assign.ExpiresAt, assign.CreatedAt,
	); err != nil {
		return err
	}
	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) RevokeRoleFromUser(ctx context.Context, userID, roleID string, outbox *identity.OutboxEvent) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`, userID, roleID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AssignRoleToClient(ctx context.Context, clientUUID, roleID, assignedBy string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO client_roles (client_uuid, role_id, assigned_by, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
		clientUUID, roleID, assignedBy, time.Now().UTC(),
	)
	return err
}

func (s *Store) RevokeRoleFromClient(ctx context.Context, clientUUID, roleID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM client_roles WHERE client_uuid = $1 AND role_id = $2`, clientUUID, roleID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) CreateGroup(ctx context.Context, g identity.Group, outbox *identity.OutboxEvent) (identity.Group, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.Group{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if g.ID == "" {
		g.ID = uuid.NewString()
	}
	if g.TenantID == "" {
		g.TenantID = identity.DefaultTenantID
	}
	now := time.Now().UTC()
	g.CreatedAt = now
	g.UpdatedAt = now
	_, err = tx.ExecContext(ctx,
		`INSERT INTO groups (id, tenant_id, name, description, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		g.ID, g.TenantID, g.Name, g.Description, now, now,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return identity.Group{}, identity.ErrAlreadyExists
		}
		return identity.Group{}, err
	}
	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return identity.Group{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return identity.Group{}, err
	}
	return g, nil
}

func (s *Store) hydrateGroupPG(ctx context.Context, g identity.Group, includeMembers bool) (identity.Group, error) {
	var roles []string
	if err := s.db.SelectContext(ctx, &roles,
		`SELECT r.name FROM roles r JOIN group_roles gr ON gr.role_id = r.id WHERE gr.group_id = $1 ORDER BY r.name`,
		g.ID,
	); err != nil {
		return identity.Group{}, err
	}
	g.Roles = roles
	if includeMembers {
		var members []string
		if err := s.db.SelectContext(ctx, &members,
			`SELECT user_id::text FROM group_memberships WHERE group_id = $1 ORDER BY user_id`,
			g.ID,
		); err != nil {
			return identity.Group{}, err
		}
		g.Members = members
	}
	return g, nil
}

func (s *Store) GetGroupByID(ctx context.Context, id string) (identity.Group, error) {
	var g identity.Group
	err := s.db.GetContext(ctx, &g, `SELECT id, tenant_id, name, description, created_at, updated_at FROM groups WHERE id = $1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Group{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.Group{}, err
	}
	return s.hydrateGroupPG(ctx, g, true)
}

func (s *Store) GetGroupByName(ctx context.Context, name string) (identity.Group, error) {
	var g identity.Group
	err := s.db.GetContext(ctx, &g, `SELECT id, tenant_id, name, description, created_at, updated_at FROM groups WHERE name = $1`, name)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Group{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.Group{}, err
	}
	return s.hydrateGroupPG(ctx, g, true)
}

func (s *Store) ListGroups(ctx context.Context) ([]identity.Group, error) {
	var rows []identity.Group
	if err := s.db.SelectContext(ctx, &rows, `SELECT id, tenant_id, name, description, created_at, updated_at FROM groups ORDER BY name`); err != nil {
		return nil, err
	}
	out := make([]identity.Group, 0, len(rows))
	for _, g := range rows {
		hg, err := s.hydrateGroupPG(ctx, g, false)
		if err != nil {
			return nil, err
		}
		out = append(out, hg)
	}
	return out, nil
}

func (s *Store) UpdateGroup(ctx context.Context, groupID, name, description string) (identity.Group, error) {
	var g identity.Group
	err := s.db.GetContext(ctx, &g, `SELECT id, tenant_id, name, description, created_at, updated_at FROM groups WHERE id = $1`, groupID)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Group{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.Group{}, err
	}
	if name == "" {
		name = g.Name
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE groups SET name = $1, description = $2, updated_at = $3 WHERE id = $4`,
		name, description, time.Now().UTC(), groupID,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return identity.Group{}, identity.ErrAlreadyExists
		}
		return identity.Group{}, err
	}
	return s.GetGroupByID(ctx, groupID)
}

func (s *Store) DeleteGroup(ctx context.Context, groupID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM groups WHERE id = $1`, groupID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) AddUserToGroup(ctx context.Context, groupID, userID, addedBy string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO group_memberships (group_id, user_id, added_by, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
		groupID, userID, addedBy, time.Now().UTC(),
	)
	return err
}

func (s *Store) RemoveUserFromGroup(ctx context.Context, groupID, userID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM group_memberships WHERE group_id = $1 AND user_id = $2`, groupID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) AssignRoleToGroup(ctx context.Context, groupID, roleID, assignedBy string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO group_roles (group_id, role_id, assigned_by, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
		groupID, roleID, assignedBy, time.Now().UTC(),
	)
	return err
}

func (s *Store) RevokeRoleFromGroup(ctx context.Context, groupID, roleID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM group_roles WHERE group_id = $1 AND role_id = $2`, groupID, roleID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) ListUserIDsByRole(ctx context.Context, roleID string) ([]string, error) {
	var out []string
	err := s.db.SelectContext(ctx, &out,
		`SELECT DISTINCT uid FROM (
			SELECT user_id::text AS uid FROM user_roles WHERE role_id = $1
			UNION
			SELECT gm.user_id::text AS uid FROM group_memberships gm
			JOIN group_roles gr ON gr.group_id = gm.group_id
			WHERE gr.role_id = $1
		) sub ORDER BY uid`,
		roleID,
	)
	return out, err
}

func (s *Store) ListClientIDsByRole(ctx context.Context, roleID string) ([]string, error) {
	var out []string
	err := s.db.SelectContext(ctx, &out,
		`SELECT DISTINCT c.client_id FROM oauth_clients c
		 JOIN client_roles cr ON cr.client_uuid = c.id
		 WHERE cr.role_id = $1 ORDER BY c.client_id`,
		roleID,
	)
	return out, err
}

func (s *Store) ListUserIDsByGroup(ctx context.Context, groupID string) ([]string, error) {
	var out []string
	err := s.db.SelectContext(ctx, &out,
		`SELECT user_id::text FROM group_memberships WHERE group_id = $1 ORDER BY user_id`,
		groupID,
	)
	return out, err
}

func (s *Store) ListRoleIDsByPermission(ctx context.Context, permissionID string) ([]string, error) {
	var out []string
	err := s.db.SelectContext(ctx, &out,
		`SELECT DISTINCT role_id::text FROM role_permissions WHERE permission_id = $1 ORDER BY role_id`,
		permissionID,
	)
	return out, err
}

func (s *Store) ResolveUserAuthorization(ctx context.Context, userID, applicationID string) (identity.AuthorizationSummary, error) {
	var userTenant string
	err := s.db.GetContext(ctx, &userTenant, `SELECT tenant_id::text FROM users WHERE id = $1`, userID)
	if errors.Is(err, sql.ErrNoRows) {
		userTenant = identity.DefaultTenantID
	} else if err != nil {
		return identity.AuthorizationSummary{}, err
	}

	var roleIDs []string
	roleSet := make(map[string]bool)
	type roleRow struct {
		ID   string `db:"id"`
		Name string `db:"name"`
	}
	var rows []roleRow
	err = s.db.SelectContext(ctx, &rows,
		`SELECT DISTINCT r.id, r.name
		 FROM roles r
		 WHERE (
			r.id IN (SELECT ur.role_id FROM user_roles ur WHERE ur.user_id = $1 AND (ur.expires_at IS NULL OR ur.expires_at > NOW()))
			OR r.id IN (
				SELECT gr.role_id FROM group_roles gr
				JOIN group_memberships gm ON gm.group_id = gr.group_id
				JOIN groups g ON g.id = gm.group_id
				WHERE gm.user_id = $1 AND g.tenant_id::text = $3
			)
		 )
		 AND (r.tenant_id IS NULL OR r.tenant_id::text = $3)
		 AND (r.application_id IS NULL OR ($2 <> '' AND r.application_id::text = $2))
		 ORDER BY r.name`,
		userID, applicationID, userTenant,
	)
	if err != nil {
		return identity.AuthorizationSummary{}, err
	}
	for _, r := range rows {
		roleIDs = append(roleIDs, r.ID)
		roleSet[r.Name] = true
	}

	allowSet := make(map[string]bool)
	denySet := make(map[string]bool)
	if len(roleIDs) > 0 {
		type permRow struct {
			Name   string `db:"name"`
			Effect string `db:"effect"`
		}
		var pRows []permRow
		if err := s.db.SelectContext(ctx, &pRows,
			`SELECT p.name, rp.effect FROM permissions p
			 JOIN role_permissions rp ON rp.permission_id = p.id
			 WHERE rp.role_id = ANY($1)
			 ORDER BY p.name`,
			textArray(roleIDs),
		); err != nil {
			return identity.AuthorizationSummary{}, err
		}
		for _, pr := range pRows {
			if strings.EqualFold(pr.Effect, "deny") {
				denySet[pr.Name] = true
			} else {
				allowSet[pr.Name] = true
			}
		}
	}

	var groups []string
	if err := s.db.SelectContext(ctx, &groups,
		`SELECT g.name FROM groups g
		 JOIN group_memberships gm ON gm.group_id = g.id
		 WHERE gm.user_id = $1 AND g.tenant_id::text = $2 ORDER BY g.name`,
		userID, userTenant,
	); err != nil {
		return identity.AuthorizationSummary{}, err
	}

	return identity.AuthorizationSummary{
		Roles:             sortedStringsFromMap(roleSet),
		Permissions:       sortedStringsFromMap(allowSet),
		DeniedPermissions: sortedStringsFromMap(denySet),
		Groups:            groups,
	}, nil
}

func (s *Store) ResolveClientAuthorization(ctx context.Context, clientUUID string) (identity.AuthorizationSummary, error) {
	type roleRow struct {
		ID   string `db:"id"`
		Name string `db:"name"`
	}
	var rows []roleRow
	if err := s.db.SelectContext(ctx, &rows,
		`SELECT r.id, r.name FROM roles r
		 JOIN client_roles cr ON cr.role_id = r.id
		 WHERE cr.client_uuid = $1 ORDER BY r.name`,
		clientUUID,
	); err != nil {
		return identity.AuthorizationSummary{}, err
	}

	var roleIDs, rolesOut []string
	for _, r := range rows {
		roleIDs = append(roleIDs, r.ID)
		rolesOut = append(rolesOut, r.Name)
	}
	allowSet := make(map[string]bool)
	denySet := make(map[string]bool)
	if len(roleIDs) > 0 {
		type permRow struct {
			Name   string `db:"name"`
			Effect string `db:"effect"`
		}
		var pRows []permRow
		if err := s.db.SelectContext(ctx, &pRows,
			`SELECT p.name, rp.effect FROM permissions p
			 JOIN role_permissions rp ON rp.permission_id = p.id
			 WHERE rp.role_id = ANY($1)
			 ORDER BY p.name`,
			textArray(roleIDs),
		); err != nil {
			return identity.AuthorizationSummary{}, err
		}
		for _, pr := range pRows {
			if strings.EqualFold(pr.Effect, "deny") {
				denySet[pr.Name] = true
			} else {
				allowSet[pr.Name] = true
			}
		}
	}
	return identity.AuthorizationSummary{
		Roles:             rolesOut,
		Permissions:       sortedStringsFromMap(allowSet),
		DeniedPermissions: sortedStringsFromMap(denySet),
	}, nil
}

func sortedStringsFromMap(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Store) InsertAuditLog(ctx context.Context, entry identity.AuditLog) error {
	if entry.ID == "" {
		entry.ID = uuid.NewString()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC().Truncate(time.Microsecond)
	}
	if len(entry.Details) == 0 {
		entry.Details = []byte(`{}`)
	}

	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7329481)`); err != nil {
		return err
	}

	var prevHash string
	err = tx.GetContext(ctx, &prevHash, `SELECT entry_hash FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 1`)
	if errors.Is(err, sql.ErrNoRows) || prevHash == "" {
		prevHash = identity.AuditGenesisHash
	} else if err != nil {
		return err
	}

	entry.PrevHash = prevHash
	entry.EntryHash = identity.ComputeAuditEntryHash(entry)

	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit_logs (id, actor, actor_type, action, target_type, target_id, details, ip_address, prev_hash, entry_hash, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11)`,
		entry.ID, entry.Actor, entry.ActorType, entry.Action, entry.TargetType, entry.TargetID, string(entry.Details), entry.IPAddress, entry.PrevHash, entry.EntryHash, entry.CreatedAt,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListAuditLogs(ctx context.Context, filter identity.AuditLogFilter) ([]identity.AuditLog, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var conds []string
	var args []any
	argIdx := 1
	if a := strings.TrimSpace(filter.Actor); a != "" {
		conds = append(conds, fmt.Sprintf("actor = $%d", argIdx))
		args = append(args, a)
		argIdx++
	}
	if act := strings.TrimSpace(filter.Action); act != "" {
		conds = append(conds, fmt.Sprintf("action = $%d", argIdx))
		args = append(args, act)
		argIdx++
	}
	if tt := strings.TrimSpace(filter.TargetType); tt != "" {
		conds = append(conds, fmt.Sprintf("target_type = $%d", argIdx))
		args = append(args, tt)
		argIdx++
	}
	if tid := strings.TrimSpace(filter.TargetID); tid != "" {
		conds = append(conds, fmt.Sprintf("target_id = $%d", argIdx))
		args = append(args, tid)
		argIdx++
	}
	if filter.From != nil {
		conds = append(conds, fmt.Sprintf("created_at >= $%d", argIdx))
		args = append(args, filter.From.UTC())
		argIdx++
	}
	if filter.To != nil {
		conds = append(conds, fmt.Sprintf("created_at <= $%d", argIdx))
		args = append(args, filter.To.UTC())
		argIdx++
	}

	query := `SELECT id, actor, actor_type, action, target_type, target_id, details, ip_address, prev_hash, entry_hash, created_at FROM audit_logs`
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, " AND ")
	}
	query += fmt.Sprintf(` ORDER BY created_at DESC LIMIT $%d`, argIdx)
	args = append(args, limit)

	var out []identity.AuditLog
	err := s.db.SelectContext(ctx, &out, query, args...)
	return out, err
}

func (s *Store) VerifyAuditLogChain(ctx context.Context) (identity.AuditChainVerification, error) {
	var rows []identity.AuditLog
	err := s.db.SelectContext(ctx, &rows,
		`SELECT id, actor, actor_type, action, target_type, target_id, details, ip_address, prev_hash, entry_hash, created_at
		 FROM audit_logs ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return identity.AuditChainVerification{}, err
	}
	return identity.VerifyAuditSequence(rows), nil
}

func (s *Store) CreateTenant(ctx context.Context, tenant identity.Tenant) (identity.Tenant, error) {
	slug := strings.ToLower(strings.TrimSpace(tenant.Slug))
	if slug == "" {
		return identity.Tenant{}, fmt.Errorf("%w: tenant slug is required", identity.ErrValidation)
	}
	if tenant.ID == "" {
		tenant.ID = uuid.NewString()
	}
	if tenant.Status == "" {
		tenant.Status = "active"
	}
	now := time.Now().UTC()
	tenant.Slug = slug
	tenant.CreatedAt = now
	tenant.UpdatedAt = now
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO tenants (id, slug, name, status, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		tenant.ID, tenant.Slug, tenant.Name, tenant.Status, now, now,
	)
	if isUniqueViolation(err) {
		return identity.Tenant{}, identity.ErrAlreadyExists
	}
	return tenant, err
}

func (s *Store) GetTenantByID(ctx context.Context, id string) (identity.Tenant, error) {
	var t identity.Tenant
	err := s.db.GetContext(ctx, &t, `SELECT id, slug, name, status, created_at, updated_at FROM tenants WHERE id = $1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Tenant{}, identity.ErrNotFound
	}
	return t, err
}

func (s *Store) GetTenantBySlug(ctx context.Context, slug string) (identity.Tenant, error) {
	var t identity.Tenant
	err := s.db.GetContext(ctx, &t, `SELECT id, slug, name, status, created_at, updated_at FROM tenants WHERE slug = $1`, strings.ToLower(strings.TrimSpace(slug)))
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Tenant{}, identity.ErrNotFound
	}
	return t, err
}

func (s *Store) ListTenants(ctx context.Context) ([]identity.Tenant, error) {
	var out []identity.Tenant
	err := s.db.SelectContext(ctx, &out, `SELECT id, slug, name, status, created_at, updated_at FROM tenants ORDER BY slug`)
	return out, err
}

func (s *Store) SetUserAttributes(ctx context.Context, userID string, attrs map[string]any) (map[string]any, error) {
	if attrs == nil {
		attrs = map[string]any{}
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		return nil, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET attributes = $1::jsonb, updated_at = $2 WHERE id = $3`, string(raw), time.Now().UTC(), userID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, identity.ErrNotFound
	}
	return attrs, nil
}

func (s *Store) GetUserAttributes(ctx context.Context, userID string) (map[string]any, error) {
	var raw []byte
	err := s.db.GetContext(ctx, &raw, `SELECT attributes FROM users WHERE id = $1`, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, identity.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]any)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out, nil
}

func (s *Store) CreateABACPolicy(ctx context.Context, policy identity.ABACPolicy) (identity.ABACPolicy, error) {
	if policy.TenantID == "" {
		policy.TenantID = identity.DefaultTenantID
	}
	if policy.ID == "" {
		policy.ID = uuid.NewString()
	}
	condRaw, err := json.Marshal(policy.Condition)
	if err != nil {
		return identity.ABACPolicy{}, err
	}
	now := time.Now().UTC()
	policy.CreatedAt = now
	policy.UpdatedAt = now
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO abac_policies (id, tenant_id, name, description, effect, permission, priority, condition, enabled, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11)`,
		policy.ID, policy.TenantID, policy.Name, policy.Description, policy.Effect, policy.Permission, policy.Priority, string(condRaw), policy.Enabled, now, now,
	)
	if isUniqueViolation(err) {
		return identity.ABACPolicy{}, identity.ErrAlreadyExists
	}
	return policy, err
}

func (s *Store) ListABACPolicies(ctx context.Context, tenantID string) ([]identity.ABACPolicy, error) {
	type abacRow struct {
		ID          string    `db:"id"`
		TenantID    string    `db:"tenant_id"`
		Name        string    `db:"name"`
		Description string    `db:"description"`
		Effect      string    `db:"effect"`
		Permission  string    `db:"permission"`
		Priority    int       `db:"priority"`
		Condition   []byte    `db:"condition"`
		Enabled     bool      `db:"enabled"`
		CreatedAt   time.Time `db:"created_at"`
		UpdatedAt   time.Time `db:"updated_at"`
	}
	var rows []abacRow
	var err error
	if tenantID != "" {
		err = s.db.SelectContext(ctx, &rows,
			`SELECT id, tenant_id, name, description, effect, permission, priority, condition, enabled, created_at, updated_at
			 FROM abac_policies WHERE tenant_id = $1 ORDER BY priority ASC, name ASC`,
			tenantID,
		)
	} else {
		err = s.db.SelectContext(ctx, &rows,
			`SELECT id, tenant_id, name, description, effect, permission, priority, condition, enabled, created_at, updated_at
			 FROM abac_policies ORDER BY priority ASC, name ASC`,
		)
	}
	if err != nil {
		return nil, err
	}
	out := make([]identity.ABACPolicy, 0, len(rows))
	for _, r := range rows {
		var cond identity.ABACCondition
		if len(r.Condition) > 0 {
			_ = json.Unmarshal(r.Condition, &cond)
		}
		out = append(out, identity.ABACPolicy{
			ID:          r.ID,
			TenantID:    r.TenantID,
			Name:        r.Name,
			Description: r.Description,
			Effect:      r.Effect,
			Permission:  r.Permission,
			Priority:    r.Priority,
			Condition:   cond,
			Enabled:     r.Enabled,
			CreatedAt:   r.CreatedAt,
			UpdatedAt:   r.UpdatedAt,
		})
	}
	return out, nil
}

func (s *Store) DeleteABACPolicy(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM abac_policies WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}
