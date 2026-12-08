package memory

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
)

func (s *Store) seedPhase3Defaults() {
	now := time.Now().UTC()
	defaultTenant := identity.Tenant{
		ID:        identity.DefaultTenantID,
		Slug:      "default",
		Name:      "Default Organization Tenant",
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.tenants[defaultTenant.ID] = defaultTenant
	s.tenantsBySlug[defaultTenant.Slug] = defaultTenant.ID

	perms := []identity.Permission{
		{ID: "10000000-0000-4000-8000-000000000001", Name: "iam:admin", Description: "Full administrative access across IAM", Resource: "iam", Action: "*", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000002", Name: "iam:users:read", Description: "Read organization users and sessions", Resource: "iam:users", Action: "read", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000003", Name: "iam:users:write", Description: "Create/suspend users, invites, and MFA resets", Resource: "iam:users", Action: "write", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000004", Name: "iam:clients:read", Description: "List clients and secret metadata", Resource: "iam:clients", Action: "read", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000005", Name: "iam:clients:write", Description: "Register, update, rotate, and disable clients", Resource: "iam:clients", Action: "write", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000006", Name: "iam:roles:read", Description: "List roles, permissions, and groups", Resource: "iam:roles", Action: "read", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000007", Name: "iam:roles:write", Description: "Manage roles, permissions, groups, assignments", Resource: "iam:roles", Action: "write", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000008", Name: "iam:keys:write", Description: "Rotate asymmetric JWT signing keys", Resource: "iam:keys", Action: "write", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000009", Name: "iam:audit:read", Description: "Query security audit logs", Resource: "iam:audit", Action: "read", CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000000010", Name: "iam:outbox:write", Description: "Inspect and requeue dead-letter outbox events", Resource: "iam:outbox", Action: "write", CreatedAt: now},
	}
	for _, p := range perms {
		s.permissions[p.ID] = p
		s.permsByName[p.Name] = p.ID
	}

	adminRole := identity.Role{
		ID:          "20000000-0000-4000-8000-000000000001",
		Name:        "org:admin",
		Description: "Organization IAM super administrator",
		IsSystem:    true,
		Permissions: []string{"iam:admin"},
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	s.roles[adminRole.ID] = adminRole
	s.rolesByName[adminRole.Name] = adminRole.ID
	s.rolePerms[adminRole.ID] = map[string]string{perms[0].ID: "allow"}
}

func (s *Store) CreatePermission(_ context.Context, p identity.Permission) (identity.Permission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.permsByName[p.Name]; ok {
		return identity.Permission{}, identity.ErrAlreadyExists
	}
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	s.permissions[p.ID] = p
	s.permsByName[p.Name] = p.ID
	return p, nil
}

func (s *Store) GetPermissionByName(_ context.Context, name string) (identity.Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.permsByName[name]
	if !ok {
		return identity.Permission{}, identity.ErrNotFound
	}
	return s.permissions[id], nil
}

func (s *Store) ListPermissions(_ context.Context) ([]identity.Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.Permission, 0, len(s.permissions))
	for _, p := range s.permissions {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) DeletePermission(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.permissions[id]
	if !ok {
		return identity.ErrNotFound
	}
	if strings.HasPrefix(p.ID, "10000000-0000-4000-8000-") {
		return fmt.Errorf("%w: system permission %q cannot be deleted", identity.ErrValidation, p.Name)
	}
	delete(s.permsByName, p.Name)
	delete(s.permissions, id)
	for _, perms := range s.rolePerms {
		delete(perms, id)
	}
	return nil
}

func (s *Store) CreateRole(_ context.Context, r identity.Role, outbox *identity.OutboxEvent) (identity.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rolesByName[r.Name]; ok {
		return identity.Role{}, identity.ErrAlreadyExists
	}
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	r.CreatedAt = now
	r.UpdatedAt = now
	s.roles[r.ID] = r
	s.rolesByName[r.Name] = r.ID
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return r, nil
}

func (s *Store) hydrateRoleLocked(r identity.Role) identity.Role {
	permEffects := s.rolePerms[r.ID]
	var allowed, denied []string
	for pid, effect := range permEffects {
		if p, ok := s.permissions[pid]; ok {
			if strings.EqualFold(effect, "deny") {
				denied = append(denied, p.Name)
			} else {
				allowed = append(allowed, p.Name)
			}
		}
	}
	sort.Strings(allowed)
	sort.Strings(denied)
	r.Permissions = allowed
	r.DeniedPermissions = denied
	return r
}

func (s *Store) GetRoleByName(_ context.Context, name string) (identity.Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.rolesByName[name]
	if !ok {
		return identity.Role{}, identity.ErrNotFound
	}
	return s.hydrateRoleLocked(s.roles[id]), nil
}

func (s *Store) GetRoleByID(_ context.Context, id string) (identity.Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.roles[id]
	if !ok {
		return identity.Role{}, identity.ErrNotFound
	}
	return s.hydrateRoleLocked(r), nil
}

func (s *Store) ListRoles(_ context.Context) ([]identity.Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.Role, 0, len(s.roles))
	for _, r := range s.roles {
		out = append(out, s.hydrateRoleLocked(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) UpdateRole(_ context.Context, roleID, description string, applicationID *string) (identity.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.roles[roleID]
	if !ok {
		return identity.Role{}, identity.ErrNotFound
	}
	if r.IsSystem {
		return identity.Role{}, fmt.Errorf("%w: system role %q cannot be modified", identity.ErrValidation, r.Name)
	}
	r.Description = description
	r.ApplicationID = applicationID
	r.UpdatedAt = time.Now().UTC()
	s.roles[roleID] = r
	return s.hydrateRoleLocked(r), nil
}

func (s *Store) DeleteRole(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.roles[id]
	if !ok {
		return identity.ErrNotFound
	}
	if r.IsSystem {
		return fmt.Errorf("%w: system role %q cannot be deleted", identity.ErrValidation, r.Name)
	}
	delete(s.rolesByName, r.Name)
	delete(s.roles, id)
	delete(s.rolePerms, id)
	for _, assigns := range s.userRoles {
		delete(assigns, id)
	}
	for _, groles := range s.groupRoles {
		delete(groles, id)
	}
	for _, croles := range s.clientRoles {
		delete(croles, id)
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

func (s *Store) AttachPermissionGrantsToRole(_ context.Context, roleID string, grants []identity.RolePermissionGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.roles[roleID]
	if !ok {
		return identity.ErrNotFound
	}
	if r.IsSystem {
		return fmt.Errorf("%w: system role %q permissions cannot be modified", identity.ErrValidation, r.Name)
	}
	if s.rolePerms[roleID] == nil {
		s.rolePerms[roleID] = make(map[string]string)
	}
	for _, g := range grants {
		if _, ok := s.permissions[g.PermissionID]; !ok {
			return identity.ErrNotFound
		}
		eff := "allow"
		if strings.EqualFold(g.Effect, "deny") {
			eff = "deny"
		}
		s.rolePerms[roleID][g.PermissionID] = eff
	}
	return nil
}

func (s *Store) DetachPermissionFromRole(_ context.Context, roleID, permissionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.roles[roleID]
	if !ok {
		return identity.ErrNotFound
	}
	if r.IsSystem {
		return fmt.Errorf("%w: system role %q permissions cannot be modified", identity.ErrValidation, r.Name)
	}
	if s.rolePerms[roleID] != nil {
		delete(s.rolePerms[roleID], permissionID)
	}
	return nil
}

func (s *Store) AssignRoleToUser(_ context.Context, assign identity.RoleAssignment, outbox *identity.OutboxEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.usersByID[assign.UserID]; !ok {
		return identity.ErrNotFound
	}
	if _, ok := s.roles[assign.RoleID]; !ok {
		return identity.ErrNotFound
	}
	if assign.ID == "" {
		assign.ID = uuid.NewString()
	}
	if assign.CreatedAt.IsZero() {
		assign.CreatedAt = time.Now().UTC()
	}
	if s.userRoles[assign.UserID] == nil {
		s.userRoles[assign.UserID] = make(map[string]identity.RoleAssignment)
	}
	s.userRoles[assign.UserID][assign.RoleID] = assign
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return nil
}

func (s *Store) RevokeRoleFromUser(_ context.Context, userID, roleID string, outbox *identity.OutboxEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userRoles[userID] == nil {
		return identity.ErrNotFound
	}
	if _, ok := s.userRoles[userID][roleID]; !ok {
		return identity.ErrNotFound
	}
	delete(s.userRoles[userID], roleID)
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return nil
}

func (s *Store) AssignRoleToClient(_ context.Context, clientUUID, roleID, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clientsByUUID[clientUUID]; !ok {
		return identity.ErrNotFound
	}
	if _, ok := s.roles[roleID]; !ok {
		return identity.ErrNotFound
	}
	if s.clientRoles[clientUUID] == nil {
		s.clientRoles[clientUUID] = make(map[string]bool)
	}
	s.clientRoles[clientUUID][roleID] = true
	return nil
}

func (s *Store) RevokeRoleFromClient(_ context.Context, clientUUID, roleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clientRoles[clientUUID] == nil || !s.clientRoles[clientUUID][roleID] {
		return identity.ErrNotFound
	}
	delete(s.clientRoles[clientUUID], roleID)
	return nil
}

func (s *Store) CreateGroup(_ context.Context, g identity.Group, outbox *identity.OutboxEvent) (identity.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.groupsByName[g.Name]; ok {
		return identity.Group{}, identity.ErrAlreadyExists
	}
	if g.ID == "" {
		g.ID = uuid.NewString()
	}
	if g.TenantID == "" {
		g.TenantID = identity.DefaultTenantID
	}
	now := time.Now().UTC()
	g.CreatedAt = now
	g.UpdatedAt = now
	s.groups[g.ID] = g
	s.groupsByName[g.Name] = g.ID
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return g, nil
}

func (s *Store) hydrateGroupLocked(g identity.Group, includeMembers bool) identity.Group {
	roleIDs := s.groupRoles[g.ID]
	names := make([]string, 0, len(roleIDs))
	for rid := range roleIDs {
		if r, ok := s.roles[rid]; ok {
			names = append(names, r.Name)
		}
	}
	sort.Strings(names)
	g.Roles = names
	if includeMembers {
		members := make([]string, 0, len(s.groupMembers[g.ID]))
		for uid := range s.groupMembers[g.ID] {
			members = append(members, uid)
		}
		sort.Strings(members)
		g.Members = members
	}
	return g
}

func (s *Store) GetGroupByID(_ context.Context, id string) (identity.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[id]
	if !ok {
		return identity.Group{}, identity.ErrNotFound
	}
	return s.hydrateGroupLocked(g, true), nil
}

func (s *Store) GetGroupByName(_ context.Context, name string) (identity.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.groupsByName[name]
	if !ok {
		return identity.Group{}, identity.ErrNotFound
	}
	return s.hydrateGroupLocked(s.groups[id], true), nil
}

func (s *Store) ListGroups(_ context.Context) ([]identity.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.Group, 0, len(s.groups))
	for _, g := range s.groups {
		out = append(out, s.hydrateGroupLocked(g, false))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) UpdateGroup(_ context.Context, groupID, name, description string) (identity.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return identity.Group{}, identity.ErrNotFound
	}
	if name != "" && name != g.Name {
		if existingID, exists := s.groupsByName[name]; exists && existingID != groupID {
			return identity.Group{}, identity.ErrAlreadyExists
		}
		delete(s.groupsByName, g.Name)
		g.Name = name
		s.groupsByName[name] = groupID
	}
	g.Description = description
	g.UpdatedAt = time.Now().UTC()
	s.groups[groupID] = g
	return s.hydrateGroupLocked(g, true), nil
}

func (s *Store) DeleteGroup(_ context.Context, groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return identity.ErrNotFound
	}
	delete(s.groupsByName, g.Name)
	delete(s.groups, groupID)
	delete(s.groupMembers, groupID)
	delete(s.groupRoles, groupID)
	return nil
}

func (s *Store) AddUserToGroup(_ context.Context, groupID, userID, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.groups[groupID]; !ok {
		return identity.ErrNotFound
	}
	if _, ok := s.usersByID[userID]; !ok {
		return identity.ErrNotFound
	}
	if s.groupMembers[groupID] == nil {
		s.groupMembers[groupID] = make(map[string]bool)
	}
	s.groupMembers[groupID][userID] = true
	return nil
}

func (s *Store) RemoveUserFromGroup(_ context.Context, groupID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.groupMembers[groupID] == nil || !s.groupMembers[groupID][userID] {
		return identity.ErrNotFound
	}
	delete(s.groupMembers[groupID], userID)
	return nil
}

func (s *Store) AssignRoleToGroup(_ context.Context, groupID, roleID, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.groups[groupID]; !ok {
		return identity.ErrNotFound
	}
	if _, ok := s.roles[roleID]; !ok {
		return identity.ErrNotFound
	}
	if s.groupRoles[groupID] == nil {
		s.groupRoles[groupID] = make(map[string]bool)
	}
	s.groupRoles[groupID][roleID] = true
	return nil
}

func (s *Store) RevokeRoleFromGroup(_ context.Context, groupID, roleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.groupRoles[groupID] == nil || !s.groupRoles[groupID][roleID] {
		return identity.ErrNotFound
	}
	delete(s.groupRoles[groupID], roleID)
	return nil
}

func (s *Store) ListUserIDsByRole(_ context.Context, roleID string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make(map[string]bool)
	for uid, assigns := range s.userRoles {
		if _, ok := assigns[roleID]; ok {
			users[uid] = true
		}
	}
	for gid, roles := range s.groupRoles {
		if !roles[roleID] {
			continue
		}
		for uid := range s.groupMembers[gid] {
			users[uid] = true
		}
	}
	return sortedKeys(users), nil
}

func (s *Store) ListClientIDsByRole(_ context.Context, roleID string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cids := make(map[string]bool)
	for cuuid, roles := range s.clientRoles {
		if !roles[roleID] {
			continue
		}
		if clientID, ok := s.clientsByUUID[cuuid]; ok {
			cids[clientID] = true
		}
	}
	return sortedKeys(cids), nil
}

func (s *Store) ListUserIDsByGroup(_ context.Context, groupID string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return sortedKeys(s.groupMembers[groupID]), nil
}

func (s *Store) ListRoleIDsByPermission(_ context.Context, permissionID string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rids := make(map[string]bool)
	for rid, perms := range s.rolePerms {
		if _, ok := perms[permissionID]; ok {
			rids[rid] = true
		}
	}
	return sortedKeys(rids), nil
}

func (s *Store) ResolveUserAuthorization(_ context.Context, userID, applicationID string) (identity.AuthorizationSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	userTenant := identity.DefaultTenantID
	if u, ok := s.usersByID[userID]; ok && u.TenantID != "" {
		userTenant = u.TenantID
	}

	now := time.Now().UTC()
	roleSet := make(map[string]bool)
	allowSet := make(map[string]bool)
	denySet := make(map[string]bool)
	groupSet := make(map[string]bool)

	collectRole := func(rid string) {
		r, ok := s.roles[rid]
		if !ok {
			return
		}
		if r.TenantID != nil && *r.TenantID != "" && *r.TenantID != userTenant {
			return
		}
		if r.ApplicationID != nil && (applicationID == "" || *r.ApplicationID != applicationID) {
			return
		}
		roleSet[r.Name] = true
		for pid, effect := range s.rolePerms[rid] {
			if p, ok := s.permissions[pid]; ok {
				if strings.EqualFold(effect, "deny") {
					denySet[p.Name] = true
				} else {
					allowSet[p.Name] = true
				}
			}
		}
	}

	for rid, assign := range s.userRoles[userID] {
		if assign.ExpiresAt != nil && !assign.ExpiresAt.After(now) {
			continue
		}
		collectRole(rid)
	}

	for gid, members := range s.groupMembers {
		if !members[userID] {
			continue
		}
		g, ok := s.groups[gid]
		if !ok {
			continue
		}
		if g.TenantID != "" && g.TenantID != userTenant {
			continue
		}
		groupSet[g.Name] = true
		for rid := range s.groupRoles[gid] {
			collectRole(rid)
		}
	}

	return identity.AuthorizationSummary{
		Roles:             sortedKeys(roleSet),
		Permissions:       sortedKeys(allowSet),
		DeniedPermissions: sortedKeys(denySet),
		Groups:            sortedKeys(groupSet),
	}, nil
}

func (s *Store) ResolveClientAuthorization(_ context.Context, clientUUID string) (identity.AuthorizationSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	roleSet := make(map[string]bool)
	allowSet := make(map[string]bool)
	denySet := make(map[string]bool)
	for rid := range s.clientRoles[clientUUID] {
		r, ok := s.roles[rid]
		if !ok {
			continue
		}
		roleSet[r.Name] = true
		for pid, effect := range s.rolePerms[rid] {
			if p, ok := s.permissions[pid]; ok {
				if strings.EqualFold(effect, "deny") {
					denySet[p.Name] = true
				} else {
					allowSet[p.Name] = true
				}
			}
		}
	}
	return identity.AuthorizationSummary{
		Roles:             sortedKeys(roleSet),
		Permissions:       sortedKeys(allowSet),
		DeniedPermissions: sortedKeys(denySet),
	}, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Store) InsertAuditLog(_ context.Context, entry identity.AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.ID == "" {
		entry.ID = uuid.NewString()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if len(entry.Details) == 0 {
		entry.Details = []byte(`{}`)
	}
	prevHash := identity.AuditGenesisHash
	if len(s.auditLogs) > 0 {
		prevHash = s.auditLogs[len(s.auditLogs)-1].EntryHash
	}
	entry.PrevHash = prevHash
	entry.EntryHash = identity.ComputeAuditEntryHash(entry)
	s.auditLogs = append(s.auditLogs, entry)
	return nil
}

func (s *Store) ListAuditLogs(_ context.Context, filter identity.AuditLogFilter) ([]identity.AuditLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	actorFilter := strings.TrimSpace(filter.Actor)
	actionFilter := strings.TrimSpace(filter.Action)
	targetTypeFilter := strings.TrimSpace(filter.TargetType)
	targetIDFilter := strings.TrimSpace(filter.TargetID)

	out := make([]identity.AuditLog, 0, limit)
	for i := len(s.auditLogs) - 1; i >= 0 && len(out) < limit; i-- {
		a := s.auditLogs[i]
		if actorFilter != "" && a.Actor != actorFilter {
			continue
		}
		if actionFilter != "" && a.Action != actionFilter {
			continue
		}
		if targetTypeFilter != "" && a.TargetType != targetTypeFilter {
			continue
		}
		if targetIDFilter != "" && a.TargetID != targetIDFilter {
			continue
		}
		if filter.From != nil && a.CreatedAt.Before(*filter.From) {
			continue
		}
		if filter.To != nil && a.CreatedAt.After(*filter.To) {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Store) VerifyAuditLogChain(_ context.Context) (identity.AuditChainVerification, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return identity.VerifyAuditSequence(s.auditLogs), nil
}

// TamperAuditLogForTest is a store-level helper allowing tests to simulate direct DB tampering / row deletion.
func (s *Store) TamperAuditLogReplaceDetails(idx int, newDetails []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx < 0 || idx >= len(s.auditLogs) {
		return false
	}
	s.auditLogs[idx].Details = newDetails
	return true
}

func (s *Store) TamperAuditLogDeleteIndex(idx int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx < 0 || idx >= len(s.auditLogs) {
		return false
	}
	s.auditLogs = append(s.auditLogs[:idx], s.auditLogs[idx+1:]...)
	return true
}

func (s *Store) CreateTenant(_ context.Context, tenant identity.Tenant) (identity.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slug := strings.ToLower(strings.TrimSpace(tenant.Slug))
	if slug == "" {
		return identity.Tenant{}, fmt.Errorf("%w: tenant slug is required", identity.ErrValidation)
	}
	if _, exists := s.tenantsBySlug[slug]; exists {
		return identity.Tenant{}, identity.ErrAlreadyExists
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
	s.tenants[tenant.ID] = tenant
	s.tenantsBySlug[slug] = tenant.ID
	return tenant, nil
}

func (s *Store) GetTenantByID(_ context.Context, id string) (identity.Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tenants[id]
	if !ok {
		return identity.Tenant{}, identity.ErrNotFound
	}
	return t, nil
}

func (s *Store) GetTenantBySlug(_ context.Context, slug string) (identity.Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.tenantsBySlug[strings.ToLower(strings.TrimSpace(slug))]
	if !ok {
		return identity.Tenant{}, identity.ErrNotFound
	}
	return s.tenants[id], nil
}

func (s *Store) ListTenants(_ context.Context) ([]identity.Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out, nil
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Store) SetUserAttributes(_ context.Context, userID string, attrs map[string]any) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.usersByID[userID]; !ok {
		return nil, identity.ErrNotFound
	}
	cp := cloneMap(attrs)
	s.userAttrs[userID] = cp
	return cloneMap(cp), nil
}

func (s *Store) GetUserAttributes(_ context.Context, userID string) (map[string]any, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.usersByID[userID]; !ok {
		return nil, identity.ErrNotFound
	}
	return cloneMap(s.userAttrs[userID]), nil
}

func (s *Store) CreateABACPolicy(_ context.Context, policy identity.ABACPolicy) (identity.ABACPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if policy.TenantID == "" {
		policy.TenantID = identity.DefaultTenantID
	}
	for _, existing := range s.abacPolicies {
		if existing.TenantID == policy.TenantID && existing.Name == policy.Name {
			return identity.ABACPolicy{}, identity.ErrAlreadyExists
		}
	}
	if policy.ID == "" {
		policy.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	policy.CreatedAt = now
	policy.UpdatedAt = now
	s.abacPolicies[policy.ID] = policy
	return policy, nil
}

func (s *Store) ListABACPolicies(_ context.Context, tenantID string) ([]identity.ABACPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.ABACPolicy, 0, len(s.abacPolicies))
	for _, p := range s.abacPolicies {
		if tenantID != "" && p.TenantID != tenantID {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (s *Store) DeleteABACPolicy(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.abacPolicies[id]; !ok {
		return identity.ErrNotFound
	}
	delete(s.abacPolicies, id)
	return nil
}
