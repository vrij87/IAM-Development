package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/jwt"
)

// ActorContext captures the authenticated admin actor, client IP, and optional JWT claims for escalation checks.
type ActorContext struct {
	Actor  string
	IP     string
	Claims *jwt.AccessTokenClaims
}

// PermissionGrantInput specifies a permission name and effect ("allow" or "deny") attached to a role.
type PermissionGrantInput struct {
	Permission string `json:"permission"`
	Effect     string `json:"effect,omitempty"`
}

// PolicyCheckItem specifies a single rule within EvaluateRequest or EvaluateBatchRequest.
type PolicyCheckItem struct {
	Permission   string `json:"permission,omitempty"`
	Role         string `json:"role,omitempty"`
	RequireMFA   bool   `json:"require_mfa,omitempty"`
	EnforceScope bool   `json:"enforce_scope,omitempty"`
}

// EvaluateRequest specifies the subject, runtime ABAC attributes, and policy constraints for /v1/authz/check.
type EvaluateRequest struct {
	Subject       string
	SubjectType   string
	ApplicationID string
	Permission    string
	Role          string
	RequireMFA    bool
	EnforceScope  bool
	TokenScopes   []string
	HeldAMR       []string
	Resource      map[string]any
	Environment   map[string]any
}

// EvaluateResponse is the authorization decision returned by EvaluateAccess.
type EvaluateResponse struct {
	Allowed           bool     `json:"allowed"`
	Reason            string   `json:"reason,omitempty"`
	MatchedPolicy     string   `json:"matched_policy,omitempty"`
	Permission        string   `json:"permission,omitempty"`
	Role              string   `json:"role,omitempty"`
	Roles             []string `json:"roles,omitempty"`
	Permissions       []string `json:"permissions,omitempty"`
	DeniedPermissions []string `json:"denied_permissions,omitempty"`
	Groups            []string `json:"groups,omitempty"`
}

// EvaluateBatchRequest evaluates multiple policy checks against a single subject lookup.
type EvaluateBatchRequest struct {
	Subject       string
	SubjectType   string
	ApplicationID string
	TokenScopes   []string
	HeldAMR       []string
	Resource      map[string]any
	Environment   map[string]any
	Checks        []PolicyCheckItem
}

// EvaluateBatchResponse holds per-check authorization outcomes plus resolved summary.
type EvaluateBatchResponse struct {
	Results           []EvaluateResponse `json:"results"`
	Roles             []string           `json:"roles"`
	Permissions       []string           `json:"permissions"`
	DeniedPermissions []string           `json:"denied_permissions,omitempty"`
	Groups            []string           `json:"groups,omitempty"`
}

// Service manages permissions, roles, groups, live RBAC/ABAC evaluation, tenant boundaries, and hash-chained audit logs.
type Service struct {
	store       identity.Store
	revCache    cache.RevocationCache
	revTTL      time.Duration
	keyProvider jwt.KeyProvider
}

// SetKeyProvider attaches an asymmetric signing key provider for cryptographically signed audit anchors.
func (s *Service) SetKeyProvider(kp jwt.KeyProvider) {
	s.keyProvider = kp
}

// NewService constructs an RBAC & policy evaluation service.
func NewService(store identity.Store, revCache cache.RevocationCache, tokenTTL time.Duration) *Service {
	if tokenTTL <= 0 {
		tokenTTL = 24 * time.Hour
	}
	return &Service{
		store:    store,
		revCache: revCache,
		revTTL:   tokenTTL,
	}
}

func (s *Service) CreatePermission(ctx context.Context, act ActorContext, name, description string) (identity.Permission, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return identity.Permission{}, fmt.Errorf("%w: permission name must be a non-empty token without whitespace", identity.ErrValidation)
	}
	if err := s.enforcePermissionsGrantBoundary(ctx, act, []string{trimmed}, "permission.create"); err != nil {
		return identity.Permission{}, err
	}
	resource, action := splitPermissionName(trimmed)
	created, err := s.store.CreatePermission(ctx, identity.Permission{
		ID:          uuid.NewString(),
		Name:        trimmed,
		Description: strings.TrimSpace(description),
		Resource:    resource,
		Action:      action,
		CreatedAt:   time.Now().UTC(),
	})
	if err != nil {
		return identity.Permission{}, err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "permission.created", "permission", created.ID, act.IP, map[string]any{
		"name": created.Name,
	})
	return created, nil
}

func (s *Service) ListPermissions(ctx context.Context) ([]identity.Permission, error) {
	return s.store.ListPermissions(ctx)
}

func (s *Service) DeletePermission(ctx context.Context, act ActorContext, idOrName string) error {
	p, err := s.resolvePermission(ctx, idOrName)
	if err != nil {
		return err
	}
	if err := s.enforcePermissionsGrantBoundary(ctx, act, []string{p.Name}, "permission.delete"); err != nil {
		return err
	}
	affectedRoleIDs, _ := s.store.ListRoleIDsByPermission(ctx, p.ID)
	affectedUsers := make(map[string]bool)
	affectedClients := make(map[string]bool)
	for _, rid := range affectedRoleIDs {
		uids, _ := s.store.ListUserIDsByRole(ctx, rid)
		for _, uid := range uids {
			affectedUsers[uid] = true
		}
		cids, _ := s.store.ListClientIDsByRole(ctx, rid)
		for _, cid := range cids {
			affectedClients[cid] = true
		}
	}

	if err := s.store.DeletePermission(ctx, p.ID); err != nil {
		return err
	}
	s.bumpUsersAndClients(ctx, affectedUsers, affectedClients)
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "permission.deleted", "permission", p.ID, act.IP, map[string]any{
		"name": p.Name,
	})
	return nil
}

func (s *Service) CreateRole(ctx context.Context, act ActorContext, name, description string, appID *string, tenantID *string, grants []PermissionGrantInput) (identity.Role, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return identity.Role{}, fmt.Errorf("%w: role name must be non-empty without whitespace", identity.ErrValidation)
	}
	var resolvedTenantID *string
	if tenantID != nil && strings.TrimSpace(*tenantID) != "" {
		tid, err := s.resolveTenantID(ctx, *tenantID)
		if err != nil {
			return identity.Role{}, err
		}
		if err := s.enforceTenantAccess(ctx, act, tid, "role.create"); err != nil {
			return identity.Role{}, err
		}
		resolvedTenantID = &tid
	} else if act.Claims != nil && act.Claims.TenantID != "" && act.Claims.TenantID != identity.DefaultTenantID {
		tid := act.Claims.TenantID
		resolvedTenantID = &tid
	}

	var normalizedAppID *string
	if appID != nil && strings.TrimSpace(*appID) != "" {
		v := strings.TrimSpace(*appID)
		app, err := s.store.GetApplicationByID(ctx, v)
		if err != nil {
			return identity.Role{}, fmt.Errorf("%w: application_id %q", err, v)
		}
		if resolvedTenantID != nil && app.TenantID != "" && app.TenantID != *resolvedTenantID {
			return identity.Role{}, fmt.Errorf("%w: application belongs to a different tenant", identity.ErrForbidden)
		}
		normalizedAppID = &v
	}

	resolvedGrants, permNames, err := s.resolvePermissionGrants(ctx, grants)
	if err != nil {
		return identity.Role{}, err
	}
	if err := s.enforcePermissionsGrantBoundary(ctx, act, permNames, "role.create"); err != nil {
		return identity.Role{}, err
	}

	now := time.Now().UTC()
	roleID := uuid.NewString()
	ev := events.NewEvent(events.EventRoleCreated, roleID, map[string]any{
		"role_id":        roleID,
		"name":           trimmed,
		"tenant_id":      resolvedTenantID,
		"application_id": normalizedAppID,
		"actor":          act.Actor,
	})
	created, err := s.store.CreateRole(ctx, identity.Role{
		ID:            roleID,
		TenantID:      resolvedTenantID,
		Name:          trimmed,
		Description:   strings.TrimSpace(description),
		ApplicationID: normalizedAppID,
		CreatedAt:     now,
		UpdatedAt:     now,
	}, &ev)
	if err != nil {
		return identity.Role{}, err
	}
	if len(resolvedGrants) > 0 {
		if err := s.store.AttachPermissionGrantsToRole(ctx, created.ID, resolvedGrants); err != nil {
			return identity.Role{}, err
		}
		if reloaded, err := s.store.GetRoleByID(ctx, created.ID); err == nil {
			created = reloaded
		}
	}

	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "role.created", "role", created.ID, act.IP, map[string]any{
		"name":               created.Name,
		"application_id":     created.ApplicationID,
		"permissions":        created.Permissions,
		"denied_permissions": created.DeniedPermissions,
	})
	return created, nil
}

func (s *Service) ListRoles(ctx context.Context) ([]identity.Role, error) {
	return s.store.ListRoles(ctx)
}

func (s *Service) GetRole(ctx context.Context, idOrName string) (identity.Role, error) {
	key := strings.TrimSpace(idOrName)
	if key == "" {
		return identity.Role{}, identity.ErrNotFound
	}
	r, err := s.store.GetRoleByID(ctx, key)
	if err == nil {
		return r, nil
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return identity.Role{}, err
	}
	return s.store.GetRoleByName(ctx, key)
}

func (s *Service) UpdateRole(ctx context.Context, act ActorContext, idOrName, description string, appID *string) (identity.Role, error) {
	role, err := s.GetRole(ctx, idOrName)
	if err != nil {
		return identity.Role{}, err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "role.update"); err != nil {
		return identity.Role{}, err
	}
	var normalizedAppID *string
	if appID != nil && strings.TrimSpace(*appID) != "" {
		v := strings.TrimSpace(*appID)
		if _, err := s.store.GetApplicationByID(ctx, v); err != nil {
			return identity.Role{}, fmt.Errorf("%w: application_id %q", err, v)
		}
		normalizedAppID = &v
	}
	updated, err := s.store.UpdateRole(ctx, role.ID, strings.TrimSpace(description), normalizedAppID)
	if err != nil {
		return identity.Role{}, err
	}
	s.revokeHoldersByRole(ctx, role.ID)
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "role.updated", "role", updated.ID, act.IP, map[string]any{
		"name":           updated.Name,
		"application_id": updated.ApplicationID,
	})
	return updated, nil
}

func (s *Service) DeleteRole(ctx context.Context, act ActorContext, idOrName string) error {
	role, err := s.GetRole(ctx, idOrName)
	if err != nil {
		return err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "role.delete"); err != nil {
		return err
	}
	userIDs, _ := s.store.ListUserIDsByRole(ctx, role.ID)
	clientIDs, _ := s.store.ListClientIDsByRole(ctx, role.ID)

	if err := s.store.DeleteRole(ctx, role.ID); err != nil {
		return err
	}
	s.bumpSlices(ctx, userIDs, clientIDs)
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "role.deleted", "role", role.ID, act.IP, map[string]any{
		"name": role.Name,
	})
	return nil
}

func (s *Service) AttachPermissionGrants(ctx context.Context, act ActorContext, roleIDOrName string, grants []PermissionGrantInput) (identity.Role, error) {
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return identity.Role{}, err
	}
	if role.IsSystem {
		return identity.Role{}, fmt.Errorf("%w: system role %q permissions cannot be modified", identity.ErrValidation, role.Name)
	}
	resolved, permNames, err := s.resolvePermissionGrants(ctx, grants)
	if err != nil {
		return identity.Role{}, err
	}
	if err := s.enforcePermissionsGrantBoundary(ctx, act, permNames, "role.permissions_attach"); err != nil {
		return identity.Role{}, err
	}
	if len(resolved) > 0 {
		if err := s.store.AttachPermissionGrantsToRole(ctx, role.ID, resolved); err != nil {
			return identity.Role{}, err
		}
	}
	updated, err := s.store.GetRoleByID(ctx, role.ID)
	if err != nil {
		return identity.Role{}, err
	}
	// If any deny permission was attached (or existing role holders need fresh evaluation), cascade revocation cutoffs.
	for _, g := range resolved {
		if strings.EqualFold(g.Effect, "deny") {
			s.revokeHoldersByRole(ctx, role.ID)
			break
		}
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "role.permissions_attached", "role", role.ID, act.IP, map[string]any{
		"role":   role.Name,
		"grants": grants,
	})
	return updated, nil
}

func (s *Service) DetachPermission(ctx context.Context, act ActorContext, roleIDOrName, permissionName string) (identity.Role, error) {
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return identity.Role{}, err
	}
	if role.IsSystem {
		return identity.Role{}, fmt.Errorf("%w: system role %q permissions cannot be modified", identity.ErrValidation, role.Name)
	}
	p, err := s.resolvePermission(ctx, permissionName)
	if err != nil {
		return identity.Role{}, err
	}
	if err := s.enforcePermissionsGrantBoundary(ctx, act, []string{p.Name}, "role.permission_detach"); err != nil {
		return identity.Role{}, err
	}
	if err := s.store.DetachPermissionFromRole(ctx, role.ID, p.ID); err != nil {
		return identity.Role{}, err
	}
	s.revokeHoldersByRole(ctx, role.ID)
	updated, err := s.store.GetRoleByID(ctx, role.ID)
	if err != nil {
		return identity.Role{}, err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "role.permission_detached", "role", role.ID, act.IP, map[string]any{
		"role":       role.Name,
		"permission": p.Name,
	})
	return updated, nil
}

func (s *Service) AssignRoleToUser(ctx context.Context, act ActorContext, userID, roleIDOrName string, expiresAt *time.Time) error {
	user, err := s.store.GetUserByID(ctx, strings.TrimSpace(userID))
	if err != nil {
		return err
	}
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return err
	}
	if role.TenantID != nil && *role.TenantID != "" && effectiveTenantID(user.TenantID) != *role.TenantID {
		return fmt.Errorf("%w: cannot assign role from tenant %q to user in tenant %q", identity.ErrForbidden, *role.TenantID, effectiveTenantID(user.TenantID))
	}
	if err := s.enforceTenantAccess(ctx, act, effectiveTenantID(user.TenantID), "user.role_assign"); err != nil {
		return err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "user.role_assign"); err != nil {
		return err
	}
	ev := events.NewEvent(events.EventRoleAssigned, user.ID, map[string]any{
		"user_id": user.ID,
		"role_id": role.ID,
		"role":    role.Name,
		"actor":   act.Actor,
	})
	if err := s.store.AssignRoleToUser(ctx, identity.RoleAssignment{
		ID:        uuid.NewString(),
		UserID:    user.ID,
		RoleID:    role.ID,
		RoleName:  role.Name,
		GrantedBy: act.Actor,
		ExpiresAt: expiresAt,
		CreatedAt: time.Now().UTC(),
	}, &ev); err != nil {
		return err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "user.role_assigned", "user", user.ID, act.IP, map[string]any{
		"role_id":    role.ID,
		"role":       role.Name,
		"expires_at": expiresAt,
	})
	return nil
}

func (s *Service) RevokeRoleFromUser(ctx context.Context, act ActorContext, userID, roleIDOrName string) error {
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "user.role_revoke"); err != nil {
		return err
	}
	ev := events.NewEvent(events.EventRoleRevoked, userID, map[string]any{
		"user_id": userID,
		"role_id": role.ID,
		"role":    role.Name,
		"actor":   act.Actor,
	})
	if err := s.store.RevokeRoleFromUser(ctx, userID, role.ID, &ev); err != nil {
		return err
	}
	if s.revCache != nil {
		s.revCache.SetUserRevokedAfter(ctx, userID, time.Now().UTC(), s.revTTL)
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "user.role_revoked", "user", userID, act.IP, map[string]any{
		"role_id": role.ID,
		"role":    role.Name,
	})
	return nil
}

func (s *Service) AssignRoleToClient(ctx context.Context, act ActorContext, clientIDOrUUID, roleIDOrName string) error {
	client, err := s.resolveClient(ctx, clientIDOrUUID)
	if err != nil {
		return err
	}
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "client.role_assign"); err != nil {
		return err
	}
	if err := s.store.AssignRoleToClient(ctx, client.ID, role.ID, act.Actor); err != nil {
		return err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "client.role_assigned", "client", client.ID, act.IP, map[string]any{
		"client_id": client.ClientID,
		"role_id":   role.ID,
		"role":      role.Name,
	})
	return nil
}

func (s *Service) RevokeRoleFromClient(ctx context.Context, act ActorContext, clientIDOrUUID, roleIDOrName string) error {
	client, err := s.resolveClient(ctx, clientIDOrUUID)
	if err != nil {
		return err
	}
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "client.role_revoke"); err != nil {
		return err
	}
	if err := s.store.RevokeRoleFromClient(ctx, client.ID, role.ID); err != nil {
		return err
	}
	if s.revCache != nil {
		s.revCache.SetClientRevokedAfter(ctx, client.ClientID, time.Now().UTC(), s.revTTL)
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "client.role_revoked", "client", client.ID, act.IP, map[string]any{
		"client_id": client.ClientID,
		"role_id":   role.ID,
		"role":      role.Name,
	})
	return nil
}

func (s *Service) CreateGroup(ctx context.Context, act ActorContext, name, description, tenantID string) (identity.Group, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return identity.Group{}, fmt.Errorf("%w: group name must be non-empty without whitespace", identity.ErrValidation)
	}
	tid, err := s.resolveGroupOrCallerTenant(ctx, act, tenantID, "group.create")
	if err != nil {
		return identity.Group{}, err
	}
	now := time.Now().UTC()
	groupID := uuid.NewString()
	ev := events.NewEvent(events.EventGroupCreated, groupID, map[string]any{
		"group_id":  groupID,
		"tenant_id": tid,
		"name":      trimmed,
		"actor":     act.Actor,
	})
	created, err := s.store.CreateGroup(ctx, identity.Group{
		ID:          groupID,
		TenantID:    tid,
		Name:        trimmed,
		Description: strings.TrimSpace(description),
		CreatedAt:   now,
		UpdatedAt:   now,
	}, &ev)
	if err != nil {
		return identity.Group{}, err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "group.created", "group", created.ID, act.IP, map[string]any{
		"name": created.Name,
	})
	return created, nil
}

func (s *Service) ListGroups(ctx context.Context) ([]identity.Group, error) {
	return s.store.ListGroups(ctx)
}

func (s *Service) GetGroup(ctx context.Context, idOrName string) (identity.Group, error) {
	key := strings.TrimSpace(idOrName)
	if key == "" {
		return identity.Group{}, identity.ErrNotFound
	}
	g, err := s.store.GetGroupByID(ctx, key)
	if err == nil {
		return g, nil
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return identity.Group{}, err
	}
	return s.store.GetGroupByName(ctx, key)
}

func (s *Service) UpdateGroup(ctx context.Context, act ActorContext, idOrName, name, description string) (identity.Group, error) {
	group, err := s.GetGroup(ctx, idOrName)
	if err != nil {
		return identity.Group{}, err
	}
	trimmedName := strings.TrimSpace(name)
	if trimmedName != "" && strings.ContainsAny(trimmedName, " \t\r\n") {
		return identity.Group{}, fmt.Errorf("%w: group name cannot contain whitespace", identity.ErrValidation)
	}
	updated, err := s.store.UpdateGroup(ctx, group.ID, trimmedName, strings.TrimSpace(description))
	if err != nil {
		return identity.Group{}, err
	}
	if trimmedName != "" && trimmedName != group.Name {
		s.revokeHoldersByGroup(ctx, group.ID)
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "group.updated", "group", updated.ID, act.IP, map[string]any{
		"name": updated.Name,
	})
	return updated, nil
}

func (s *Service) DeleteGroup(ctx context.Context, act ActorContext, idOrName string) error {
	group, err := s.GetGroup(ctx, idOrName)
	if err != nil {
		return err
	}
	for _, roleName := range group.Roles {
		if r, err := s.store.GetRoleByName(ctx, roleName); err == nil {
			if err := s.enforceRoleBoundary(ctx, act, r, "group.delete"); err != nil {
				return err
			}
		}
	}
	members, _ := s.store.ListUserIDsByGroup(ctx, group.ID)
	if err := s.store.DeleteGroup(ctx, group.ID); err != nil {
		return err
	}
	s.bumpSlices(ctx, members, nil)
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "group.deleted", "group", group.ID, act.IP, map[string]any{
		"name": group.Name,
	})
	return nil
}

func (s *Service) AddUserToGroup(ctx context.Context, act ActorContext, groupIDOrName, userID string) error {
	group, err := s.GetGroup(ctx, groupIDOrName)
	if err != nil {
		return err
	}
	for _, roleName := range group.Roles {
		if r, err := s.store.GetRoleByName(ctx, roleName); err == nil {
			if err := s.enforceRoleBoundary(ctx, act, r, "group.member_add"); err != nil {
				return err
			}
		}
	}
	user, err := s.store.GetUserByID(ctx, strings.TrimSpace(userID))
	if err != nil {
		return err
	}
	if effectiveTenantID(group.TenantID) != effectiveTenantID(user.TenantID) {
		return fmt.Errorf("%w: cannot add user from tenant %q to group in tenant %q", identity.ErrForbidden, effectiveTenantID(user.TenantID), effectiveTenantID(group.TenantID))
	}
	if err := s.enforceTenantAccess(ctx, act, effectiveTenantID(group.TenantID), "group.member_add"); err != nil {
		return err
	}
	if err := s.store.AddUserToGroup(ctx, group.ID, user.ID, act.Actor); err != nil {
		return err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "group.member_added", "group", group.ID, act.IP, map[string]any{
		"group":   group.Name,
		"user_id": user.ID,
	})
	return nil
}

func (s *Service) RemoveUserFromGroup(ctx context.Context, act ActorContext, groupIDOrName, userID string) error {
	group, err := s.GetGroup(ctx, groupIDOrName)
	if err != nil {
		return err
	}
	if err := s.store.RemoveUserFromGroup(ctx, group.ID, strings.TrimSpace(userID)); err != nil {
		return err
	}
	if s.revCache != nil {
		s.revCache.SetUserRevokedAfter(ctx, userID, time.Now().UTC(), s.revTTL)
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "group.member_removed", "group", group.ID, act.IP, map[string]any{
		"group":   group.Name,
		"user_id": userID,
	})
	return nil
}

func (s *Service) AssignRoleToGroup(ctx context.Context, act ActorContext, groupIDOrName, roleIDOrName string) error {
	group, err := s.GetGroup(ctx, groupIDOrName)
	if err != nil {
		return err
	}
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return err
	}
	if role.TenantID != nil && *role.TenantID != "" && effectiveTenantID(group.TenantID) != *role.TenantID {
		return fmt.Errorf("%w: cannot assign role from tenant %q to group in tenant %q", identity.ErrForbidden, *role.TenantID, effectiveTenantID(group.TenantID))
	}
	if err := s.enforceTenantAccess(ctx, act, effectiveTenantID(group.TenantID), "group.role_assign"); err != nil {
		return err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "group.role_assign"); err != nil {
		return err
	}
	if err := s.store.AssignRoleToGroup(ctx, group.ID, role.ID, act.Actor); err != nil {
		return err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "group.role_assigned", "group", group.ID, act.IP, map[string]any{
		"group":   group.Name,
		"role_id": role.ID,
		"role":    role.Name,
	})
	return nil
}

func (s *Service) RevokeRoleFromGroup(ctx context.Context, act ActorContext, groupIDOrName, roleIDOrName string) error {
	group, err := s.GetGroup(ctx, groupIDOrName)
	if err != nil {
		return err
	}
	role, err := s.GetRole(ctx, roleIDOrName)
	if err != nil {
		return err
	}
	if err := s.enforceRoleBoundary(ctx, act, role, "group.role_revoke"); err != nil {
		return err
	}
	if err := s.store.RevokeRoleFromGroup(ctx, group.ID, role.ID); err != nil {
		return err
	}
	s.revokeHoldersByGroup(ctx, group.ID)
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "group.role_revoked", "group", group.ID, act.IP, map[string]any{
		"group":   group.Name,
		"role_id": role.ID,
		"role":    role.Name,
	})
	return nil
}

func (s *Service) ResolveUserAuthorization(ctx context.Context, userID, applicationID string) (identity.AuthorizationSummary, error) {
	return s.store.ResolveUserAuthorization(ctx, userID, applicationID)
}

func (s *Service) ResolveClientAuthorization(ctx context.Context, clientIDOrUUID string) (identity.AuthorizationSummary, error) {
	client, err := s.resolveClient(ctx, clientIDOrUUID)
	if err != nil {
		return identity.AuthorizationSummary{}, err
	}
	return s.store.ResolveClientAuthorization(ctx, client.ID)
}

// ResolveTokenAuthorization resolves live RBAC authorization for an already-verified access token.
func (s *Service) ResolveTokenAuthorization(ctx context.Context, claims jwt.AccessTokenClaims) (identity.AuthorizationSummary, error) {
	if claims.TokenUse == "m2m" || strings.HasPrefix(claims.Subject, "client:") {
		return s.ResolveClientAuthorization(ctx, claims.ClientID)
	}
	var appID string
	if claims.ClientID != "" {
		if client, err := s.store.GetClientByClientID(ctx, claims.ClientID); err == nil {
			appID = client.ApplicationID
		}
	}
	return s.store.ResolveUserAuthorization(ctx, claims.Subject, appID)
}

// EvaluateAccess evaluates live RBAC (allow + deny-overrides-allow), ABAC policies, OAuth scope intersection, and MFA assurance.
func (s *Service) EvaluateAccess(ctx context.Context, req EvaluateRequest) (EvaluateResponse, error) {
	summary, abacCtx, policies, err := s.loadSubjectAuthAndABAC(ctx, req.Subject, req.SubjectType, req.ApplicationID, req.HeldAMR, req.Resource, req.Environment)
	if err != nil {
		return EvaluateResponse{}, err
	}
	res := evaluateSingleCheck(summary, PolicyCheckItem{
		Permission:   req.Permission,
		Role:         req.Role,
		RequireMFA:   req.RequireMFA,
		EnforceScope: req.EnforceScope,
	}, req.TokenScopes, req.HeldAMR, abacCtx, policies, true)
	return res, nil
}

// EvaluateBatch evaluates multiple policy checks against a single resolved RBAC + ABAC authorization context.
func (s *Service) EvaluateBatch(ctx context.Context, req EvaluateBatchRequest) (EvaluateBatchResponse, error) {
	if len(req.Checks) == 0 || len(req.Checks) > 50 {
		return EvaluateBatchResponse{}, fmt.Errorf("%w: checks must contain between 1 and 50 items", identity.ErrValidation)
	}
	summary, abacCtx, policies, err := s.loadSubjectAuthAndABAC(ctx, req.Subject, req.SubjectType, req.ApplicationID, req.HeldAMR, req.Resource, req.Environment)
	if err != nil {
		return EvaluateBatchResponse{}, err
	}
	results := make([]EvaluateResponse, 0, len(req.Checks))
	for _, chk := range req.Checks {
		results = append(results, evaluateSingleCheck(summary, chk, req.TokenScopes, req.HeldAMR, abacCtx, policies, false))
	}
	return EvaluateBatchResponse{
		Results:           results,
		Roles:             summary.Roles,
		Permissions:       summary.Permissions,
		DeniedPermissions: summary.DeniedPermissions,
		Groups:            summary.Groups,
	}, nil
}

func (s *Service) loadSubjectAuthAndABAC(
	ctx context.Context,
	subject, subjectType, appID string,
	heldAMR []string,
	resource, environment map[string]any,
) (identity.AuthorizationSummary, ABACContext, []identity.ABACPolicy, error) {
	summary, err := s.loadSubjectSummary(ctx, subject, subjectType, appID)
	if err != nil {
		return identity.AuthorizationSummary{}, ABACContext{}, nil, err
	}

	tenantID := identity.DefaultTenantID
	subjAttrs := map[string]any{
		"id":    subject,
		"roles": summary.Roles,
	}
	if strings.EqualFold(strings.TrimSpace(subjectType), "client") {
		if c, err := s.resolveClient(ctx, subject); err == nil {
			subjAttrs["client_id"] = c.ClientID
			if app, err := s.store.GetApplicationByID(ctx, c.ApplicationID); err == nil {
				tenantID = effectiveTenantID(app.TenantID)
			}
		}
	} else {
		if u, err := s.store.GetUserByID(ctx, subject); err == nil {
			tenantID = effectiveTenantID(u.TenantID)
			subjAttrs["email"] = u.Email
			subjAttrs["email_verified"] = u.EmailVerified
		}
		if attrs, err := s.store.GetUserAttributes(ctx, subject); err == nil {
			for k, v := range attrs {
				subjAttrs[k] = v
			}
		}
	}
	subjAttrs["tenant_id"] = tenantID

	envMap := make(map[string]any, len(environment)+1)
	for k, v := range environment {
		envMap[k] = v
	}
	envMap["mfa_verified"] = jwt.HasMFA(heldAMR)

	policies, _ := s.store.ListABACPolicies(ctx, tenantID)
	return summary, ABACContext{
		Subject:     subjAttrs,
		Resource:    resource,
		Environment: envMap,
	}, policies, nil
}

func (s *Service) loadSubjectSummary(ctx context.Context, subject, subjectType, appID string) (identity.AuthorizationSummary, error) {
	if strings.TrimSpace(subject) == "" {
		return identity.AuthorizationSummary{}, fmt.Errorf("%w: subject is required", identity.ErrValidation)
	}
	if strings.EqualFold(strings.TrimSpace(subjectType), "client") {
		return s.ResolveClientAuthorization(ctx, subject)
	}
	return s.ResolveUserAuthorization(ctx, subject, appID)
}

func evaluateSingleCheck(
	summary identity.AuthorizationSummary,
	item PolicyCheckItem,
	tokenScopes []string,
	heldAMR []string,
	abacCtx ABACContext,
	policies []identity.ABACPolicy,
	includeSummary bool,
) EvaluateResponse {
	resp := EvaluateResponse{
		Permission: item.Permission,
		Role:       item.Role,
	}
	if includeSummary {
		resp.Roles = summary.Roles
		resp.Permissions = summary.Permissions
		resp.DeniedPermissions = summary.DeniedPermissions
		resp.Groups = summary.Groups
	}

	if item.RequireMFA && !jwt.HasMFA(heldAMR) {
		resp.Reason = "mfa_required"
		return resp
	}

	// 1. Explicit RBAC deny OR matching ABAC deny always overrides allow grants.
	if item.Permission != "" && jwt.HasPermission(summary.DeniedPermissions, item.Permission) {
		resp.Reason = "explicitly_denied"
		return resp
	}
	abacAllowedBy := ""
	if item.Permission != "" {
		for _, pol := range policies {
			if !pol.Enabled || !jwt.HasPermission([]string{pol.Permission}, item.Permission) {
				continue
			}
			if EvaluateABACCondition(pol.Condition, abacCtx) {
				if strings.EqualFold(pol.Effect, "deny") {
					resp.Reason = "abac_denied"
					resp.MatchedPolicy = pol.Name
					return resp
				}
				if abacAllowedBy == "" {
					abacAllowedBy = pol.Name
				}
			}
		}
	}

	// 2. Role check (when explicit role required).
	isOrgAdmin := jwt.HasRole(summary.Roles, "org:admin") || jwt.HasPermissionWithDeny(summary.Permissions, summary.DeniedPermissions, "*")
	if item.Role != "" && !isOrgAdmin && !jwt.HasRole(summary.Roles, item.Role) {
		resp.Reason = "missing_required_role"
		return resp
	}

	// 3. Permission check satisfied by RBAC allow OR matching ABAC allow policy.
	if item.Permission != "" && !isOrgAdmin && !jwt.HasPermissionWithDeny(summary.Permissions, summary.DeniedPermissions, item.Permission) {
		if abacAllowedBy == "" {
			resp.Reason = "missing_required_permission"
			return resp
		}
		resp.MatchedPolicy = abacAllowedBy
	}

	// 4. Optional OAuth Scope-to-Permission intersection.
	if item.EnforceScope && item.Permission != "" && !jwt.HasPermission(tokenScopes, item.Permission) {
		resp.Reason = "insufficient_token_scope"
		return resp
	}

	resp.Allowed = true
	return resp
}

// RecordAudit writes an immutable hash-chained administrative/RBAC/security audit event. Sensitive keys are redacted.
func (s *Service) RecordAudit(ctx context.Context, actor, actorType, action, targetType, targetID, ip string, details map[string]any) {
	if s == nil || s.store == nil {
		return
	}
	if actor == "" {
		actor = "admin-api"
	}
	if actorType == "" {
		actorType = actorTypeFromString(actor)
	}
	raw, _ := json.Marshal(sanitizeDetails(details))
	_ = s.store.InsertAuditLog(ctx, identity.AuditLog{
		ID:         uuid.NewString(),
		Actor:      actor,
		ActorType:  actorType,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Details:    raw,
		IPAddress:  ip,
		CreatedAt:  time.Now().UTC().Truncate(time.Microsecond),
	})
}

func (s *Service) ListAuditLogs(ctx context.Context, filter identity.AuditLogFilter) ([]identity.AuditLog, error) {
	return s.store.ListAuditLogs(ctx, filter)
}

func (s *Service) VerifyAuditLogChain(ctx context.Context) (identity.AuditChainVerification, error) {
	return s.store.VerifyAuditLogChain(ctx)
}

// AnchorAuditLog verifies the current SHA-256 chain, produces a JWS-signed checkpoint receipt,
// and persists an audit.anchor.v1 outbox event for external replication (Kafka/Redpanda).
func (s *Service) AnchorAuditLog(ctx context.Context, act ActorContext) (identity.AuditAnchor, error) {
	ver, err := s.store.VerifyAuditLogChain(ctx)
	if err != nil {
		return identity.AuditAnchor{}, err
	}
	if !ver.Valid {
		return identity.AuditAnchor{}, fmt.Errorf("%w: audit log hash chain broken at id %s (%s)", identity.ErrValidation, ver.BrokenID, ver.Reason)
	}

	headHash := identity.AuditGenesisHash
	headID := ""
	latest, err := s.store.ListAuditLogs(ctx, identity.AuditLogFilter{Limit: 1})
	if err == nil && len(latest) > 0 {
		headHash = latest[0].EntryHash
		headID = latest[0].ID
	}

	anchor := identity.AuditAnchor{
		AnchorID:      uuid.NewString(),
		CheckedRows:   ver.CheckedRows,
		HeadID:        headID,
		HeadEntryHash: headHash,
		AnchoredAt:    time.Now().UTC(),
	}

	if s.keyProvider != nil {
		kid, alg, signer, err := s.keyProvider.ActiveSigningKey()
		if err != nil {
			return identity.AuditAnchor{}, err
		}
		payload, _ := json.Marshal(anchor)
		opts := (&jose.SignerOptions{}).WithType("AUDIT-ANCHOR+JWS").WithHeader(jose.HeaderKey("kid"), kid)
		joseSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: signer}, opts)
		if err != nil {
			return identity.AuditAnchor{}, fmt.Errorf("create anchor signer: %w", err)
		}
		jwsObj, err := joseSigner.Sign(payload)
		if err != nil {
			return identity.AuditAnchor{}, fmt.Errorf("sign audit anchor: %w", err)
		}
		compact, err := jwsObj.CompactSerialize()
		if err != nil {
			return identity.AuditAnchor{}, err
		}
		anchor.KeyID = kid
		anchor.Signature = compact
	}

	ev := events.NewEvent(events.EventAuditAnchored, anchor.AnchorID, map[string]any{
		"anchor_id":       anchor.AnchorID,
		"checked_rows":    anchor.CheckedRows,
		"head_id":         anchor.HeadID,
		"head_entry_hash": anchor.HeadEntryHash,
		"kid":             anchor.KeyID,
		"signature":       anchor.Signature,
		"anchored_at":     anchor.AnchoredAt,
		"actor":           act.Actor,
	})
	if err := s.store.InsertOutboxEvent(ctx, ev); err != nil {
		return identity.AuditAnchor{}, err
	}
	return anchor, nil
}

// Tenant Management & Cross-Tenant Isolation Helpers

func (s *Service) CreateTenant(ctx context.Context, act ActorContext, slug, name string) (identity.Tenant, error) {
	if act.Claims != nil && !isPlatformSuperAdmin(act.Claims) {
		return identity.Tenant{}, fmt.Errorf("%w: only platform org:admin may create tenants", identity.ErrForbidden)
	}
	cleanSlug := strings.ToLower(strings.TrimSpace(slug))
	if cleanSlug == "" || strings.ContainsAny(cleanSlug, " \t\r\n") {
		return identity.Tenant{}, fmt.Errorf("%w: tenant slug must be non-empty without whitespace", identity.ErrValidation)
	}
	created, err := s.store.CreateTenant(ctx, identity.Tenant{
		ID:   uuid.NewString(),
		Slug: cleanSlug,
		Name: strings.TrimSpace(name),
	})
	if err != nil {
		return identity.Tenant{}, err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "tenant.created", "tenant", created.ID, act.IP, map[string]any{
		"slug": created.Slug,
	})
	return created, nil
}

func (s *Service) ListTenants(ctx context.Context) ([]identity.Tenant, error) {
	return s.store.ListTenants(ctx)
}

func (s *Service) SetUserAttributes(ctx context.Context, act ActorContext, userID string, attrs map[string]any) (map[string]any, error) {
	u, err := s.store.GetUserByID(ctx, strings.TrimSpace(userID))
	if err != nil {
		return nil, err
	}
	if err := s.enforceTenantAccess(ctx, act, effectiveTenantID(u.TenantID), "user.attributes_update"); err != nil {
		return nil, err
	}
	updated, err := s.store.SetUserAttributes(ctx, u.ID, attrs)
	if err != nil {
		return nil, err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "user.attributes_updated", "user", u.ID, act.IP, map[string]any{
		"keys": len(updated),
	})
	return updated, nil
}

func (s *Service) GetUserAttributes(ctx context.Context, act ActorContext, userID string) (map[string]any, error) {
	u, err := s.store.GetUserByID(ctx, strings.TrimSpace(userID))
	if err != nil {
		return nil, err
	}
	if err := s.enforceTenantAccess(ctx, act, effectiveTenantID(u.TenantID), "user.attributes_read"); err != nil {
		return nil, err
	}
	return s.store.GetUserAttributes(ctx, u.ID)
}

func (s *Service) CreateABACPolicy(ctx context.Context, act ActorContext, tenantID, name, description, effect, permission string, priority int, cond identity.ABACCondition) (identity.ABACPolicy, error) {
	trimName := strings.TrimSpace(name)
	trimPerm := strings.TrimSpace(permission)
	eff := strings.ToLower(strings.TrimSpace(effect))
	if trimName == "" || trimPerm == "" || (eff != "allow" && eff != "deny") {
		return identity.ABACPolicy{}, fmt.Errorf("%w: policy name, permission, and effect (allow|deny) are required", identity.ErrValidation)
	}
	if err := ValidateABACCondition(cond); err != nil {
		return identity.ABACPolicy{}, err
	}
	tid, err := s.resolveGroupOrCallerTenant(ctx, act, tenantID, "abac.policy_create")
	if err != nil {
		return identity.ABACPolicy{}, err
	}
	if err := s.enforcePermissionsGrantBoundary(ctx, act, []string{trimPerm}, "abac.policy_create"); err != nil {
		return identity.ABACPolicy{}, err
	}
	if priority <= 0 {
		priority = 100
	}
	created, err := s.store.CreateABACPolicy(ctx, identity.ABACPolicy{
		ID:          uuid.NewString(),
		TenantID:    tid,
		Name:        trimName,
		Description: strings.TrimSpace(description),
		Effect:      eff,
		Permission:  trimPerm,
		Priority:    priority,
		Condition:   cond,
		Enabled:     true,
	})
	if err != nil {
		return identity.ABACPolicy{}, err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "abac_policy.created", "abac_policy", created.ID, act.IP, map[string]any{
		"name":       created.Name,
		"tenant_id":  created.TenantID,
		"effect":     created.Effect,
		"permission": created.Permission,
	})
	return created, nil
}

func (s *Service) ListABACPolicies(ctx context.Context, act ActorContext, tenantID string) ([]identity.ABACPolicy, error) {
	if tenantID != "" {
		tid, err := s.resolveTenantID(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if err := s.enforceTenantAccess(ctx, act, tid, "abac.policy_list"); err != nil {
			return nil, err
		}
		return s.store.ListABACPolicies(ctx, tid)
	}
	if act.Claims != nil && !isPlatformSuperAdmin(act.Claims) && act.Claims.TenantID != "" {
		return s.store.ListABACPolicies(ctx, act.Claims.TenantID)
	}
	return s.store.ListABACPolicies(ctx, "")
}

func (s *Service) DeleteABACPolicy(ctx context.Context, act ActorContext, id string) error {
	policies, err := s.store.ListABACPolicies(ctx, "")
	if err != nil {
		return err
	}
	for _, p := range policies {
		if p.ID == id {
			if err := s.enforceTenantAccess(ctx, act, p.TenantID, "abac.policy_delete"); err != nil {
				return err
			}
			break
		}
	}
	if err := s.store.DeleteABACPolicy(ctx, id); err != nil {
		return err
	}
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "abac_policy.deleted", "abac_policy", id, act.IP, nil)
	return nil
}

func effectiveTenantID(tid string) string {
	if strings.TrimSpace(tid) == "" {
		return identity.DefaultTenantID
	}
	return strings.TrimSpace(tid)
}

func (s *Service) resolveTenantID(ctx context.Context, idOrSlug string) (string, error) {
	key := strings.TrimSpace(idOrSlug)
	if key == "" {
		return identity.DefaultTenantID, nil
	}
	if t, err := s.store.GetTenantByID(ctx, key); err == nil {
		return t.ID, nil
	}
	if t, err := s.store.GetTenantBySlug(ctx, key); err == nil {
		return t.ID, nil
	}
	return "", fmt.Errorf("%w: tenant %q", identity.ErrNotFound, idOrSlug)
}

func isPlatformSuperAdmin(claims *jwt.AccessTokenClaims) bool {
	if claims == nil {
		return true
	}
	isPlatformTenant := effectiveTenantID(claims.TenantID) == identity.DefaultTenantID
	return isPlatformTenant && (jwt.HasRole(claims.Roles, "org:admin") || jwt.HasPermission(claims.Permissions, "*"))
}

func (s *Service) resolveGroupOrCallerTenant(ctx context.Context, act ActorContext, tenantID, op string) (string, error) {
	if strings.TrimSpace(tenantID) != "" {
		tid, err := s.resolveTenantID(ctx, tenantID)
		if err != nil {
			return "", err
		}
		if err := s.enforceTenantAccess(ctx, act, tid, op); err != nil {
			return "", err
		}
		return tid, nil
	}
	if act.Claims != nil && strings.TrimSpace(act.Claims.TenantID) != "" {
		return act.Claims.TenantID, nil
	}
	return identity.DefaultTenantID, nil
}

func (s *Service) enforceTenantAccess(ctx context.Context, act ActorContext, targetTenantID, operation string) error {
	if act.Claims == nil || isPlatformSuperAdmin(act.Claims) {
		return nil
	}
	callerTenant := effectiveTenantID(act.Claims.TenantID)
	if callerTenant != effectiveTenantID(targetTenantID) {
		s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "tenant.isolation_blocked", "tenant", targetTenantID, act.IP, map[string]any{
			"operation":     operation,
			"caller_tenant": callerTenant,
		})
		return fmt.Errorf("%w: cross-tenant access denied", identity.ErrForbidden)
	}
	return nil
}

func (s *Service) enforceRoleBoundary(ctx context.Context, act ActorContext, role identity.Role, operation string) error {
	if act.Claims == nil {
		return nil
	}
	live, err := s.ResolveTokenAuthorization(ctx, *act.Claims)
	if err != nil {
		return err
	}
	if isSuperAdminSummary(live) {
		return nil
	}
	if role.IsSystem || role.Name == "org:admin" {
		s.recordEscalationBlocked(ctx, act, operation, role.Name)
		return fmt.Errorf("%w: only org:admin may manage system role %q", identity.ErrForbidden, role.Name)
	}
	for _, p := range role.Permissions {
		if isReservedSuperPermission(p) || !jwt.HasPermissionWithDeny(live.Permissions, live.DeniedPermissions, p) {
			s.recordEscalationBlocked(ctx, act, operation, p)
			return fmt.Errorf("%w: cannot delegate unheld permission %q", identity.ErrForbidden, p)
		}
	}
	return nil
}

func (s *Service) enforcePermissionsGrantBoundary(ctx context.Context, act ActorContext, permissions []string, operation string) error {
	if act.Claims == nil || len(permissions) == 0 {
		return nil
	}
	live, err := s.ResolveTokenAuthorization(ctx, *act.Claims)
	if err != nil {
		return err
	}
	if isSuperAdminSummary(live) {
		return nil
	}
	for _, p := range permissions {
		if isReservedSuperPermission(p) || !jwt.HasPermissionWithDeny(live.Permissions, live.DeniedPermissions, p) {
			s.recordEscalationBlocked(ctx, act, operation, p)
			return fmt.Errorf("%w: cannot manage unheld or privileged permission %q", identity.ErrForbidden, p)
		}
	}
	return nil
}

func (s *Service) recordEscalationBlocked(ctx context.Context, act ActorContext, operation, detail string) {
	s.RecordAudit(ctx, act.Actor, actorTypeFromString(act.Actor), "rbac.escalation_blocked", "rbac", detail, act.IP, map[string]any{
		"operation": operation,
		"subject":   detail,
	})
}

func isSuperAdminSummary(summary identity.AuthorizationSummary) bool {
	if jwt.HasPermission(summary.DeniedPermissions, "iam:admin") || jwt.HasPermission(summary.DeniedPermissions, "*") {
		return false
	}
	return jwt.HasRole(summary.Roles, "org:admin") ||
		jwt.HasPermission(summary.Permissions, "iam:admin") ||
		jwt.HasPermission(summary.Permissions, "*")
}

func isReservedSuperPermission(p string) bool {
	switch strings.TrimSpace(p) {
	case "*", "iam:admin", "iam:*", "iam:keys:write":
		return true
	default:
		return false
	}
}

func (s *Service) revokeHoldersByRole(ctx context.Context, roleID string) {
	if s.revCache == nil {
		return
	}
	userIDs, _ := s.store.ListUserIDsByRole(ctx, roleID)
	clientIDs, _ := s.store.ListClientIDsByRole(ctx, roleID)
	s.bumpSlices(ctx, userIDs, clientIDs)
}

func (s *Service) revokeHoldersByGroup(ctx context.Context, groupID string) {
	if s.revCache == nil {
		return
	}
	userIDs, _ := s.store.ListUserIDsByGroup(ctx, groupID)
	s.bumpSlices(ctx, userIDs, nil)
}

func (s *Service) bumpUsersAndClients(ctx context.Context, users, clients map[string]bool) {
	if s.revCache == nil {
		return
	}
	now := time.Now().UTC()
	for uid := range users {
		s.revCache.SetUserRevokedAfter(ctx, uid, now, s.revTTL)
	}
	for cid := range clients {
		s.revCache.SetClientRevokedAfter(ctx, cid, now, s.revTTL)
	}
}

func (s *Service) bumpSlices(ctx context.Context, userIDs, clientIDs []string) {
	if s.revCache == nil {
		return
	}
	now := time.Now().UTC()
	for _, uid := range userIDs {
		s.revCache.SetUserRevokedAfter(ctx, uid, now, s.revTTL)
	}
	for _, cid := range clientIDs {
		s.revCache.SetClientRevokedAfter(ctx, cid, now, s.revTTL)
	}
}

func (s *Service) resolveClient(ctx context.Context, idOrClientID string) (identity.OAuthClient, error) {
	key := strings.TrimSpace(idOrClientID)
	if key == "" {
		return identity.OAuthClient{}, identity.ErrNotFound
	}
	c, err := s.store.GetClientByUUID(ctx, key)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return identity.OAuthClient{}, err
	}
	return s.store.GetClientByClientID(ctx, key)
}

func (s *Service) resolvePermission(ctx context.Context, nameOrID string) (identity.Permission, error) {
	key := strings.TrimSpace(nameOrID)
	if key == "" {
		return identity.Permission{}, identity.ErrNotFound
	}
	p, err := s.store.GetPermissionByName(ctx, key)
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return identity.Permission{}, err
	}
	all, err := s.store.ListPermissions(ctx)
	if err != nil {
		return identity.Permission{}, err
	}
	for _, cand := range all {
		if cand.ID == key {
			return cand, nil
		}
	}
	return identity.Permission{}, fmt.Errorf("%w: permission %q", identity.ErrNotFound, nameOrID)
}

func (s *Service) resolvePermissionGrants(ctx context.Context, grants []PermissionGrantInput) ([]identity.RolePermissionGrant, []string, error) {
	if len(grants) == 0 {
		return nil, nil, nil
	}
	out := make([]identity.RolePermissionGrant, 0, len(grants))
	names := make([]string, 0, len(grants))
	for _, g := range grants {
		rawName := strings.TrimSpace(g.Permission)
		if rawName == "" {
			continue
		}
		eff := strings.ToLower(strings.TrimSpace(g.Effect))
		if strings.HasPrefix(rawName, "deny:") {
			eff = "deny"
			rawName = strings.TrimPrefix(rawName, "deny:")
		}
		if eff == "" {
			eff = "allow"
		}
		if eff != "allow" && eff != "deny" {
			return nil, nil, fmt.Errorf("%w: invalid permission effect %q (must be allow or deny)", identity.ErrValidation, g.Effect)
		}
		p, err := s.resolvePermission(ctx, rawName)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, identity.RolePermissionGrant{
			PermissionID: p.ID,
			Effect:       eff,
		})
		names = append(names, p.Name)
	}
	return out, names, nil
}

func splitPermissionName(name string) (string, string) {
	parts := strings.SplitN(name, ":", 2)
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return parts[0], parts[1]
	}
	return name, "*"
}

func actorTypeFromString(actor string) string {
	switch {
	case strings.HasPrefix(actor, "user:"):
		return "user"
	case strings.HasPrefix(actor, "client:"):
		return "client"
	case strings.HasPrefix(actor, "mtls:"):
		return "mtls"
	default:
		return "admin_secret"
	}
}

func sanitizeDetails(details map[string]any) map[string]any {
	if len(details) == 0 {
		return map[string]any{}
	}
	clean := make(map[string]any, len(details))
	for k, v := range details {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") {
			continue
		}
		clean[k] = v
	}
	return clean
}
