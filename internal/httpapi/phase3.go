package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/rbac"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/middleware"
)

func (s *Server) actorContextFromRequest(r *http.Request) rbac.ActorContext {
	var claimsPtr *jwt.AccessTokenClaims
	if c, ok := middleware.ClaimsFromContext(r.Context()); ok && c.Subject != "" {
		cp := c
		claimsPtr = &cp
	}
	return rbac.ActorContext{
		Actor:  middleware.AdminActorFromRequest(r),
		IP:     middleware.ExtractClientIP(r),
		Claims: claimsPtr,
	}
}

func (s *Server) recordAdminAudit(r *http.Request, action, targetType, targetID string, details map[string]any) {
	if s.rbacSvc == nil {
		return
	}
	actor := middleware.AdminActorFromRequest(r)
	ip := middleware.ExtractClientIP(r)
	s.rbacSvc.RecordAudit(r.Context(), actor, "", action, targetType, targetID, ip, details)
}

// RecordAdminAccessDenied satisfies middleware.AdminDenialAuditor to record 403 admin denials.
func (s *Server) RecordAdminAccessDenied(ctx context.Context, actor, method, path, reason, ip string) {
	s.metrics.RecordAdminAccessDenied(reason)
	if s.rbacSvc == nil {
		return
	}
	s.rbacSvc.RecordAudit(ctx, actor, "", "admin.access_denied", "endpoint", method+" "+path, ip, map[string]any{
		"reason": reason,
	})
}

func (s *Server) handleGetMyAuthorization(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	appID := ""
	if claims.ClientID != "" {
		if client, err := s.store.GetClientByClientID(r.Context(), claims.ClientID); err == nil {
			appID = client.ApplicationID
		}
	}
	summary, err := s.rbacSvc.ResolveUserAuthorization(r.Context(), claims.Subject, appID)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleAuthzCheck(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		UserID        string                 `json:"user_id"`
		Subject       string                 `json:"subject"`
		SubjectType   string                 `json:"subject_type"`
		ApplicationID string                 `json:"application_id"`
		Permission    string                 `json:"permission"`
		Role          string                 `json:"role"`
		RequireMFA    bool                   `json:"require_mfa"`
		EnforceScope  bool                   `json:"enforce_scope"`
		Scope         string                 `json:"scope"`
		Scopes        []string               `json:"scopes"`
		Resource      map[string]any         `json:"resource"`
		Environment   map[string]any         `json:"environment"`
		Checks        []rbac.PolicyCheckItem `json:"checks"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	targetSubject := strings.TrimSpace(req.UserID)
	if targetSubject == "" {
		targetSubject = strings.TrimSpace(req.Subject)
	}
	subjectType := strings.TrimSpace(req.SubjectType)

	if targetSubject == "" || targetSubject == claims.Subject {
		targetSubject = claims.Subject
		if claims.TokenUse == "m2m" || strings.HasPrefix(claims.Subject, "client:") {
			subjectType = "client"
			targetSubject = claims.ClientID
		} else {
			subjectType = "user"
		}
		if req.ApplicationID == "" && claims.ClientID != "" {
			if client, err := s.store.GetClientByClientID(r.Context(), claims.ClientID); err == nil {
				req.ApplicationID = client.ApplicationID
			}
		}
	} else {
		isAdminCaller := jwt.HasRole(claims.Roles, "org:admin") ||
			jwt.HasPermissionWithDeny(claims.Permissions, claims.DeniedPermissions, "iam:admin") ||
			jwt.HasPermissionWithDeny(claims.Permissions, claims.DeniedPermissions, "iam:users:read") ||
			jwt.HasPermissionWithDeny(claims.Permissions, claims.DeniedPermissions, "*")
		if !isAdminCaller && s.rbacSvc != nil {
			if live, err := s.rbacSvc.ResolveTokenAuthorization(r.Context(), claims); err == nil {
				isAdminCaller = jwt.HasRole(live.Roles, "org:admin") ||
					jwt.HasPermissionWithDeny(live.Permissions, live.DeniedPermissions, "iam:admin") ||
					jwt.HasPermissionWithDeny(live.Permissions, live.DeniedPermissions, "iam:users:read") ||
					jwt.HasPermissionWithDeny(live.Permissions, live.DeniedPermissions, "*")
			}
		}
		if !isAdminCaller {
			writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions to check another subject")
			return
		}
		if claims.TenantID != "" && claims.TenantID != identity.DefaultTenantID {
			if u, err := s.store.GetUserByID(r.Context(), targetSubject); err == nil && u.TenantID != "" && u.TenantID != claims.TenantID {
				writeError(w, http.StatusForbidden, "forbidden", "cross-tenant authorization check denied")
				return
			}
		}
	}

	var heldAMR []string
	var tokenScopes []string
	if targetSubject == claims.Subject || (subjectType == "client" && targetSubject == claims.ClientID) {
		heldAMR = claims.AMR
		tokenScopes = strings.Fields(claims.Scope)
	}
	if len(req.Scopes) > 0 {
		tokenScopes = req.Scopes
	} else if strings.TrimSpace(req.Scope) != "" {
		tokenScopes = strings.Fields(req.Scope)
	}
	envMap := make(map[string]any, len(req.Environment)+1)
	for k, v := range req.Environment {
		envMap[k] = v
	}
	if _, hasIP := envMap["ip"]; !hasIP {
		envMap["ip"] = middleware.ExtractClientIP(r)
	}

	if len(req.Checks) > 0 {
		batchResp, err := s.rbacSvc.EvaluateBatch(r.Context(), rbac.EvaluateBatchRequest{
			Subject:       targetSubject,
			SubjectType:   subjectType,
			ApplicationID: req.ApplicationID,
			TokenScopes:   tokenScopes,
			HeldAMR:       heldAMR,
			Resource:      req.Resource,
			Environment:   envMap,
			Checks:        req.Checks,
		})
		if err != nil {
			s.mapDomainError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, batchResp)
		return
	}

	decision, err := s.rbacSvc.EvaluateAccess(r.Context(), rbac.EvaluateRequest{
		Subject:       targetSubject,
		SubjectType:   subjectType,
		ApplicationID: req.ApplicationID,
		Permission:    req.Permission,
		Role:          req.Role,
		RequireMFA:    req.RequireMFA,
		EnforceScope:  req.EnforceScope,
		TokenScopes:   tokenScopes,
		HeldAMR:       heldAMR,
		Resource:      req.Resource,
		Environment:   envMap,
	})
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, decision)
}

func (s *Server) handleAdminCreatePermission(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	p, err := s.rbacSvc.CreatePermission(r.Context(), s.actorContextFromRequest(r), req.Name, req.Description)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleAdminListPermissions(w http.ResponseWriter, r *http.Request) {
	list, err := s.rbacSvc.ListPermissions(r.Context())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": list})
}

func (s *Server) handleAdminDeletePermission(w http.ResponseWriter, r *http.Request) {
	perm := r.PathValue("permission")
	if err := s.rbacSvc.DeletePermission(r.Context(), s.actorContextFromRequest(r), perm); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func buildGrants(perms []string, single string, effect string, explicit []rbac.PermissionGrantInput) []rbac.PermissionGrantInput {
	if len(explicit) > 0 {
		return explicit
	}
	out := make([]rbac.PermissionGrantInput, 0, len(perms)+1)
	for _, p := range perms {
		out = append(out, rbac.PermissionGrantInput{Permission: p, Effect: effect})
	}
	if single != "" {
		out = append(out, rbac.PermissionGrantInput{Permission: single, Effect: effect})
	}
	return out
}

func (s *Server) handleAdminCreateRole(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string                      `json:"name"`
		Description   string                      `json:"description"`
		TenantID      *string                     `json:"tenant_id"`
		ApplicationID *string                     `json:"application_id"`
		Permissions   []string                    `json:"permissions"`
		Effect        string                      `json:"effect"`
		Grants        []rbac.PermissionGrantInput `json:"grants"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	grants := buildGrants(req.Permissions, "", req.Effect, req.Grants)
	role, err := s.rbacSvc.CreateRole(r.Context(), s.actorContextFromRequest(r), req.Name, req.Description, req.ApplicationID, req.TenantID, grants)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, role)
}

func (s *Server) handleAdminListRoles(w http.ResponseWriter, r *http.Request) {
	list, err := s.rbacSvc.ListRoles(r.Context())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": list})
}

func (s *Server) handleAdminGetRole(w http.ResponseWriter, r *http.Request) {
	role, err := s.rbacSvc.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, role)
}

func (s *Server) handleAdminUpdateRole(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Description   string  `json:"description"`
		ApplicationID *string `json:"application_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	updated, err := s.rbacSvc.UpdateRole(r.Context(), s.actorContextFromRequest(r), r.PathValue("id"), req.Description, req.ApplicationID)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminDeleteRole(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.rbacSvc.DeleteRole(r.Context(), s.actorContextFromRequest(r), id); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleAdminAttachRolePermissions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Permissions []string                    `json:"permissions"`
		Permission  string                      `json:"permission"`
		Effect      string                      `json:"effect"`
		Grants      []rbac.PermissionGrantInput `json:"grants"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	grants := buildGrants(req.Permissions, req.Permission, req.Effect, req.Grants)
	if len(grants) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "permissions or grants array is required")
		return
	}
	updated, err := s.rbacSvc.AttachPermissionGrants(r.Context(), s.actorContextFromRequest(r), id, grants)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminDetachRolePermission(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	perm := r.PathValue("permission")
	updated, err := s.rbacSvc.DetachPermission(r.Context(), s.actorContextFromRequest(r), id, perm)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminAssignUserRole(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	var req struct {
		Role      string     `json:"role"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.rbacSvc.AssignRoleToUser(r.Context(), s.actorContextFromRequest(r), userID, req.Role, req.ExpiresAt); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"assigned": true})
}

func (s *Server) handleAdminRevokeUserRole(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	role := r.PathValue("role")
	if err := s.rbacSvc.RevokeRoleFromUser(r.Context(), s.actorContextFromRequest(r), userID, role); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleAdminGetUserAuthorization(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	appID := r.URL.Query().Get("application_id")
	summary, err := s.rbacSvc.ResolveUserAuthorization(r.Context(), userID, appID)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleAdminAssignClientRole(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("id")
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.rbacSvc.AssignRoleToClient(r.Context(), s.actorContextFromRequest(r), clientID, req.Role); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"assigned": true})
}

func (s *Server) handleAdminRevokeClientRole(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("id")
	role := r.PathValue("role")
	if err := s.rbacSvc.RevokeRoleFromClient(r.Context(), s.actorContextFromRequest(r), clientID, role); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleAdminGetClientAuthorization(w http.ResponseWriter, r *http.Request) {
	summary, err := s.rbacSvc.ResolveClientAuthorization(r.Context(), r.PathValue("id"))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleAdminCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	g, err := s.rbacSvc.CreateGroup(r.Context(), s.actorContextFromRequest(r), req.Name, req.Description, req.TenantID)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleAdminListGroups(w http.ResponseWriter, r *http.Request) {
	list, err := s.rbacSvc.ListGroups(r.Context())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": list})
}

func (s *Server) handleAdminGetGroup(w http.ResponseWriter, r *http.Request) {
	g, err := s.rbacSvc.GetGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleAdminUpdateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	updated, err := s.rbacSvc.UpdateGroup(r.Context(), s.actorContextFromRequest(r), r.PathValue("id"), req.Name, req.Description)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.rbacSvc.DeleteGroup(r.Context(), s.actorContextFromRequest(r), r.PathValue("id")); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleAdminAddGroupMember(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	var req struct {
		UserID string `json:"user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.rbacSvc.AddUserToGroup(r.Context(), s.actorContextFromRequest(r), groupID, req.UserID); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"added": true})
}

func (s *Server) handleAdminRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	userID := r.PathValue("user_id")
	if err := s.rbacSvc.RemoveUserFromGroup(r.Context(), s.actorContextFromRequest(r), groupID, userID); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
}

func (s *Server) handleAdminAssignGroupRole(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.rbacSvc.AssignRoleToGroup(r.Context(), s.actorContextFromRequest(r), groupID, req.Role); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"assigned": true})
}

func (s *Server) handleAdminRevokeGroupRole(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	role := r.PathValue("role")
	if err := s.rbacSvc.RevokeRoleFromGroup(r.Context(), s.actorContextFromRequest(r), groupID, role); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleAdminListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	filter := identity.AuditLogFilter{
		Actor:      r.URL.Query().Get("actor"),
		Action:     r.URL.Query().Get("action"),
		TargetType: r.URL.Query().Get("target_type"),
		TargetID:   r.URL.Query().Get("target_id"),
		Limit:      limit,
	}
	if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
		t, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "from must be RFC3339 timestamp")
			return
		}
		filter.From = &t
	}
	if rawTo := strings.TrimSpace(r.URL.Query().Get("to")); rawTo != "" {
		t, err := time.Parse(time.RFC3339, rawTo)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "to must be RFC3339 timestamp")
			return
		}
		filter.To = &t
	}
	logs, err := s.rbacSvc.ListAuditLogs(r.Context(), filter)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": logs})
}

func (s *Server) handleAdminVerifyAuditLogs(w http.ResponseWriter, r *http.Request) {
	res, err := s.rbacSvc.VerifyAuditLogChain(r.Context())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.metrics.RecordAuditVerify(res.Valid)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdminAnchorAuditLogs(w http.ResponseWriter, r *http.Request) {
	anchor, err := s.rbacSvc.AnchorAuditLog(r.Context(), s.actorContextFromRequest(r))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, anchor)
}

func (s *Server) handleAdminCreateTenant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	tenant, err := s.rbacSvc.CreateTenant(r.Context(), s.actorContextFromRequest(r), req.Slug, req.Name)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, tenant)
}

func (s *Server) handleAdminListTenants(w http.ResponseWriter, r *http.Request) {
	list, err := s.rbacSvc.ListTenants(r.Context())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": list})
}

func (s *Server) handleAdminSetUserAttributes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Attributes map[string]any `json:"attributes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	updated, err := s.rbacSvc.SetUserAttributes(r.Context(), s.actorContextFromRequest(r), r.PathValue("id"), req.Attributes)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attributes": updated})
}

func (s *Server) handleAdminGetUserAttributes(w http.ResponseWriter, r *http.Request) {
	attrs, err := s.rbacSvc.GetUserAttributes(r.Context(), s.actorContextFromRequest(r), r.PathValue("id"))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attributes": attrs})
}

func (s *Server) handleAdminCreatePolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string                 `json:"tenant_id"`
		Name        string                 `json:"name"`
		Description string                 `json:"description"`
		Effect      string                 `json:"effect"`
		Permission  string                 `json:"permission"`
		Priority    int                    `json:"priority"`
		Condition   identity.ABACCondition `json:"condition"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	pol, err := s.rbacSvc.CreateABACPolicy(r.Context(), s.actorContextFromRequest(r), req.TenantID, req.Name, req.Description, req.Effect, req.Permission, req.Priority, req.Condition)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, pol)
}

func (s *Server) handleAdminListPolicies(w http.ResponseWriter, r *http.Request) {
	list, err := s.rbacSvc.ListABACPolicies(r.Context(), s.actorContextFromRequest(r), r.URL.Query().Get("tenant_id"))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": list})
}

func (s *Server) handleAdminDeletePolicy(w http.ResponseWriter, r *http.Request) {
	if err := s.rbacSvc.DeleteABACPolicy(r.Context(), s.actorContextFromRequest(r), r.PathValue("id")); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleChangeMyPassword(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		CurrentPassword     string `json:"current_password"`
		NewPassword         string `json:"new_password"`
		RevokeOtherSessions *bool  `json:"revoke_other_sessions"`
		RevokeAllSessions   bool   `json:"revoke_all_sessions"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	keepSessionID := claims.SessionID
	if req.RevokeAllSessions {
		keepSessionID = ""
	}
	if err := s.userSvc.ChangePassword(r.Context(), claims.Subject, keepSessionID, req.CurrentPassword, req.NewPassword); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	if s.rbacSvc != nil {
		s.rbacSvc.RecordAudit(r.Context(), "user:"+claims.Subject, "user", "user.password_changed", "user", claims.Subject, middleware.ExtractClientIP(r), map[string]any{
			"revoke_all": req.RevokeAllSessions,
		})
	}
	writeJSON(w, http.StatusOK, map[string]bool{"password_changed": true})
}

func (s *Server) resolveRequestedTenant(r *http.Request, explicitTenant string) string {
	t := strings.TrimSpace(explicitTenant)
	if t != "" {
		if found, err := s.store.GetTenantByID(r.Context(), t); err == nil {
			return found.ID
		}
		if found, err := s.store.GetTenantBySlug(r.Context(), t); err == nil {
			return found.ID
		}
		return t
	}
	if claims, ok := middleware.ClaimsFromContext(r.Context()); ok && strings.TrimSpace(claims.TenantID) != "" {
		return claims.TenantID
	}
	return identity.DefaultTenantID
}

func (s *Server) callerCanAccessTenant(r *http.Request, targetTenant string) bool {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		return true
	}
	callerTenant := claims.TenantID
	if callerTenant == "" {
		callerTenant = identity.DefaultTenantID
	}
	if callerTenant == identity.DefaultTenantID && jwt.HasRole(claims.Roles, "org:admin") {
		return true
	}
	return callerTenant == targetTenant
}
