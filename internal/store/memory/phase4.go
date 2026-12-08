package memory

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
)

func (s *Store) CreateWebAuthnCredential(_ context.Context, cred identity.WebAuthnCredential) (identity.WebAuthnCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.webauthnByCID[cred.CredentialID]; exists {
		return identity.WebAuthnCredential{}, identity.ErrAlreadyExists
	}
	if cred.ID == "" {
		cred.ID = uuid.NewString()
	}
	cred.CreatedAt = time.Now().UTC()
	cp := cred
	cp.PublicKeyJSON = append([]byte(nil), cred.PublicKeyJSON...)
	cp.Transports = append([]string(nil), cred.Transports...)
	s.webauthnCreds[cred.ID] = cp
	s.webauthnByCID[cred.CredentialID] = cred.ID
	return cp, nil
}

func (s *Store) ListWebAuthnCredentials(_ context.Context, userID string) ([]identity.WebAuthnCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []identity.WebAuthnCredential
	for _, c := range s.webauthnCreds {
		if c.UserID == userID {
			cp := c
			cp.PublicKeyJSON = append([]byte(nil), c.PublicKeyJSON...)
			cp.Transports = append([]string(nil), c.Transports...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) GetWebAuthnCredentialByCredID(_ context.Context, credentialID string) (identity.WebAuthnCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.webauthnByCID[credentialID]
	if !ok {
		return identity.WebAuthnCredential{}, identity.ErrNotFound
	}
	c := s.webauthnCreds[id]
	cp := c
	cp.PublicKeyJSON = append([]byte(nil), c.PublicKeyJSON...)
	cp.Transports = append([]string(nil), c.Transports...)
	return cp, nil
}

func (s *Store) UpdateWebAuthnSignCount(_ context.Context, credentialID string, newCount uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.webauthnByCID[credentialID]
	if !ok {
		return identity.ErrNotFound
	}
	c := s.webauthnCreds[id]
	now := time.Now().UTC()
	c.SignCount = newCount
	c.LastUsedAt = &now
	s.webauthnCreds[id] = c
	return nil
}

func (s *Store) DeleteWebAuthnCredential(_ context.Context, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.webauthnCreds[id]
	if !ok || c.UserID != userID {
		return identity.ErrNotFound
	}
	delete(s.webauthnByCID, c.CredentialID)
	delete(s.webauthnCreds, id)
	return nil
}

func (s *Store) CreatePersonalAccessToken(_ context.Context, pat identity.PersonalAccessToken) (identity.PersonalAccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.patsByHash[pat.TokenHash]; exists {
		return identity.PersonalAccessToken{}, identity.ErrAlreadyExists
	}
	if pat.ID == "" {
		pat.ID = uuid.NewString()
	}
	if pat.TenantID == "" {
		pat.TenantID = identity.DefaultTenantID
	}
	pat.CreatedAt = time.Now().UTC()
	cp := pat
	cp.Scopes = append([]string(nil), pat.Scopes...)
	s.patsByID[pat.ID] = cp
	s.patsByHash[pat.TokenHash] = pat.ID
	return cp, nil
}

func (s *Store) GetPersonalAccessTokenByHash(_ context.Context, tokenHash string) (identity.PersonalAccessToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.patsByHash[tokenHash]
	if !ok {
		return identity.PersonalAccessToken{}, identity.ErrNotFound
	}
	cp := s.patsByID[id]
	cp.Scopes = append([]string(nil), cp.Scopes...)
	return cp, nil
}

func (s *Store) ListPersonalAccessTokens(_ context.Context, userID string) ([]identity.PersonalAccessToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []identity.PersonalAccessToken
	for _, p := range s.patsByID {
		if p.UserID == userID {
			cp := p
			cp.TokenHash = ""
			cp.Scopes = append([]string(nil), p.Scopes...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) TouchPersonalAccessToken(_ context.Context, id string, usedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.patsByID[id]
	if !ok {
		return identity.ErrNotFound
	}
	p.LastUsedAt = &usedAt
	s.patsByID[id] = p
	return nil
}

func (s *Store) RevokePersonalAccessToken(_ context.Context, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.patsByID[id]
	if !ok || p.UserID != userID {
		return identity.ErrNotFound
	}
	if p.RevokedAt == nil {
		now := time.Now().UTC()
		p.RevokedAt = &now
		s.patsByID[id] = p
	}
	return nil
}

func (s *Store) CreateAdminApprovalRequest(_ context.Context, req identity.AdminApprovalRequest) (identity.AdminApprovalRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.ID == "" {
		req.ID = uuid.NewString()
	}
	req.Status = "pending"
	req.CreatedAt = time.Now().UTC()
	s.adminApprovals[req.ID] = req
	return req, nil
}

func (s *Store) GetAdminApprovalRequest(_ context.Context, id string) (identity.AdminApprovalRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	req, ok := s.adminApprovals[id]
	if !ok {
		return identity.AdminApprovalRequest{}, identity.ErrNotFound
	}
	return req, nil
}

func (s *Store) ListAdminApprovalRequests(_ context.Context, status string) ([]identity.AdminApprovalRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	norm := strings.TrimSpace(status)
	var out []identity.AdminApprovalRequest
	for _, r := range s.adminApprovals {
		if norm == "" || r.Status == norm {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) ApproveAdminApprovalRequest(_ context.Context, id, approverActor string) (identity.AdminApprovalRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.adminApprovals[id]
	if !ok {
		return identity.AdminApprovalRequest{}, identity.ErrNotFound
	}
	now := time.Now().UTC()
	if !req.ExpiresAt.After(now) {
		req.Status = "expired"
		s.adminApprovals[id] = req
		return identity.AdminApprovalRequest{}, identity.ErrChallengeInvalid
	}
	if req.Status != "pending" {
		return identity.AdminApprovalRequest{}, identity.ErrChallengeInvalid
	}
	if req.RequestedBy == approverActor {
		return identity.AdminApprovalRequest{}, identity.ErrForbidden
	}
	req.ApprovedBy = approverActor
	req.Status = "approved"
	req.ApprovedAt = &now
	s.adminApprovals[id] = req
	return req, nil
}

func (s *Store) ConsumeAdminApprovalRequest(_ context.Context, id, action, targetID, executorActor string) (identity.AdminApprovalRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.adminApprovals[id]
	if !ok {
		return identity.AdminApprovalRequest{}, identity.ErrDualControlRequired
	}
	now := time.Now().UTC()
	if req.Status != "approved" || !req.ExpiresAt.After(now) || req.Action != action || (req.TargetID != targetID && req.TargetID != "*") {
		return identity.AdminApprovalRequest{}, identity.ErrDualControlRequired
	}
	if req.ApprovedBy == executorActor {
		return identity.AdminApprovalRequest{}, identity.ErrForbidden
	}
	req.Status = "consumed"
	req.ConsumedAt = &now
	s.adminApprovals[id] = req
	return req, nil
}
