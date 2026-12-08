package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/webauthn"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/middleware"
)

func (s *Server) extractDPoPJKT(w http.ResponseWriter, r *http.Request) (string, bool) {
	proof := strings.TrimSpace(r.Header.Get("DPoP"))
	if proof == "" {
		return "", true
	}
	res, err := s.tokenSvc.VerifyDPoPProof(r.Context(), proof, r.Method, jwt.ExpectedRequestHTU(r), "")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_dpop", err.Error())
		return "", false
	}
	return res.JKT, true
}

func (s *Server) requireSensitiveAdminGuard(action string, targetFn func(*http.Request) string, condFn func(*http.Request) bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if condFn != nil && !condFn(r) {
			next(w, r)
			return
		}
		actor := middleware.AdminActorFromRequest(r)
		ip := middleware.ExtractClientIP(r)
		claims, hasJWT := middleware.ClaimsFromContext(r.Context())
		if hasJWT {
			maxAge := s.opts.AdminStepUpMaxAge
			if maxAge <= 0 {
				maxAge = 5 * time.Minute
			}
			authTime := time.Unix(claims.AuthTime, 0).UTC()
			if !jwt.HasMFA(claims.AMR) || claims.AuthTime <= 0 || time.Since(authTime) > maxAge {
				s.RecordAdminAccessDenied(r.Context(), actor, r.Method, r.URL.Path, "step_up_mfa_required", ip)
				writeError(w, http.StatusForbidden, "step_up_required", "fresh MFA verification within step_up_max_age is required for this sensitive admin operation")
				return
			}
		}

		approvalID := strings.TrimSpace(r.Header.Get("X-Admin-Approval-ID"))
		if s.opts.RequireDualControl || approvalID != "" {
			if approvalID == "" {
				s.RecordAdminAccessDenied(r.Context(), actor, r.Method, r.URL.Path, "dual_control_required", ip)
				writeError(w, http.StatusForbidden, "dual_control_required", "two-person approval (X-Admin-Approval-ID) is required for this operation")
				return
			}
			target := ""
			if targetFn != nil {
				target = targetFn(r)
			}
			appReq, err := s.store.ConsumeAdminApprovalRequest(r.Context(), approvalID, action, target, actor)
			if err != nil {
				if errors.Is(err, identity.ErrForbidden) {
					s.RecordAdminAccessDenied(r.Context(), actor, r.Method, r.URL.Path, "dual_control_approver_cannot_execute", ip)
					writeError(w, http.StatusForbidden, "dual_control_required", "approver cannot execute their own approved operation")
					return
				}
				s.RecordAdminAccessDenied(r.Context(), actor, r.Method, r.URL.Path, "dual_control_required", ip)
				writeError(w, http.StatusForbidden, "dual_control_required", "invalid, expired, unapproved, or mismatched X-Admin-Approval-ID")
				return
			}
			s.recordAdminAudit(r, "admin.approval_consumed", "approval", approvalID, map[string]any{
				"action":      action,
				"target_id":   target,
				"approved_by": appReq.ApprovedBy,
			})
		}

		next(w, r)
	}
}

func (s *Server) handleStepUpReauth(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		MFACode string `json:"mfa_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	dpopJKT, ok := s.extractDPoPJKT(w, r)
	if !ok {
		return
	}
	pair, err := s.authSvc.StepUpReauthenticate(r.Context(), claims, req.MFACode, dpopJKT)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

func (s *Server) handleCreateMyPAT(w http.ResponseWriter, r *http.Request) {
	if s.patSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "PAT service unavailable")
		return
	}
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		Name             string   `json:"name"`
		Scopes           []string `json:"scopes"`
		Scope            string   `json:"scope"`
		ExpiresInSeconds int64    `json:"expires_in_seconds"`
		ExpiresInDays    int64    `json:"expires_in_days"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	ttl := time.Duration(req.ExpiresInSeconds) * time.Second
	if ttl <= 0 && req.ExpiresInDays > 0 {
		ttl = time.Duration(req.ExpiresInDays) * 24 * time.Hour
	}
	res, err := s.patSvc.CreatePAT(r.Context(), claims.Subject, claims.TenantID, req.Name, normalizeScopes(req.Scope, req.Scopes), ttl)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleListMyPATs(w http.ResponseWriter, r *http.Request) {
	if s.patSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "PAT service unavailable")
		return
	}
	claims, _ := middleware.ClaimsFromContext(r.Context())
	list, err := s.patSvc.ListUserPATs(r.Context(), claims.Subject)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": list})
}

func (s *Server) handleRevokeMyPAT(w http.ResponseWriter, r *http.Request) {
	if s.patSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "PAT service unavailable")
		return
	}
	claims, _ := middleware.ClaimsFromContext(r.Context())
	if err := s.patSvc.RevokeUserPAT(r.Context(), claims.Subject, r.PathValue("id")); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleWebAuthnRegisterStart(w http.ResponseWriter, r *http.Request) {
	if s.webauthnSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "WebAuthn service unavailable")
		return
	}
	claims, _ := middleware.ClaimsFromContext(r.Context())
	opts, err := s.webauthnSvc.BeginRegistration(r.Context(), claims.Subject)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if s.webauthnSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "WebAuthn service unavailable")
		return
	}
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		Challenge         string   `json:"challenge"`
		ClientDataJSON    string   `json:"client_data_json"`
		AttestationObject string   `json:"attestation_object"`
		Label             string   `json:"label"`
		Transports        []string `json:"transports"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cred, err := s.webauthnSvc.FinishRegistration(r.Context(), claims.Subject, req.Challenge, req.ClientDataJSON, req.AttestationObject, req.Label, req.Transports)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, cred)
}

func (s *Server) handleListMyPasskeys(w http.ResponseWriter, r *http.Request) {
	if s.webauthnSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "WebAuthn service unavailable")
		return
	}
	claims, _ := middleware.ClaimsFromContext(r.Context())
	creds, err := s.webauthnSvc.ListCredentials(r.Context(), claims.Subject)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": creds})
}

func (s *Server) handleDeleteMyPasskey(w http.ResponseWriter, r *http.Request) {
	if s.webauthnSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "WebAuthn service unavailable")
		return
	}
	claims, _ := middleware.ClaimsFromContext(r.Context())
	if err := s.webauthnSvc.DeleteCredential(r.Context(), claims.Subject, r.PathValue("id")); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleWebAuthnLoginStart(w http.ResponseWriter, r *http.Request) {
	if s.webauthnSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "WebAuthn service unavailable")
		return
	}
	var req struct {
		ClientID string `json:"client_id"`
		Email    string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	opts, err := s.webauthnSvc.BeginLogin(r.Context(), req.ClientID, req.Email)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if s.webauthnSvc == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "WebAuthn service unavailable")
		return
	}
	var req struct {
		ClientID          string   `json:"client_id"`
		ClientSecret      string   `json:"client_secret"`
		Challenge         string   `json:"challenge"`
		CredentialID      string   `json:"credential_id"`
		ClientDataJSON    string   `json:"client_data_json"`
		AuthenticatorData string   `json:"authenticator_data"`
		Signature         string   `json:"signature"`
		Scope             string   `json:"scope"`
		Scopes            []string `json:"scopes"`
		DeviceLabel       string   `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	client, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	dpopJKT, ok := s.extractDPoPJKT(w, r)
	if !ok {
		return
	}
	pair, user, err := s.webauthnSvc.FinishLogin(
		r.Context(),
		client,
		normalizeScopes(req.Scope, req.Scopes),
		req.Challenge,
		req.CredentialID,
		req.ClientDataJSON,
		req.AuthenticatorData,
		req.Signature,
		dpopJKT,
		middleware.ExtractClientIP(r),
		r.UserAgent(),
		req.DeviceLabel,
	)
	if err != nil {
		if errors.Is(err, webauthn.ErrClonedAuthenticator) {
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": pair, "user": user})
}

func (s *Server) handleAdminCreateApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action     string `json:"action"`
		TargetID   string `json:"target_id"`
		Reason     string `json:"reason"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	action := strings.TrimSpace(req.Action)
	target := strings.TrimSpace(req.TargetID)
	if action == "" || target == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "action and target_id are required")
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 || ttl > time.Hour {
		ttl = 15 * time.Minute
	}
	actor := middleware.AdminActorFromRequest(r)
	created, err := s.store.CreateAdminApprovalRequest(r.Context(), identity.AdminApprovalRequest{
		ID:          uuid.NewString(),
		Action:      action,
		TargetID:    target,
		RequestedBy: actor,
		Reason:      strings.TrimSpace(req.Reason),
		ExpiresAt:   time.Now().UTC().Add(ttl),
	})
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "admin.approval_requested", "approval", created.ID, map[string]any{"action": action, "target_id": target})
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleAdminListApprovals(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListAdminApprovalRequests(r.Context(), r.URL.Query().Get("status"))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

func (s *Server) handleAdminApproveApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	actor := middleware.AdminActorFromRequest(r)
	approved, err := s.store.ApproveAdminApprovalRequest(r.Context(), id, actor)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "admin.approval_approved", "approval", id, map[string]any{"action": approved.Action, "target_id": approved.TargetID, "requested_by": approved.RequestedBy})
	writeJSON(w, http.StatusOK, approved)
}
