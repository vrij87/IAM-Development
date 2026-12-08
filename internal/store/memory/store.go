package memory

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/jwt"
)

// Store is a thread-safe in-memory implementation of identity.Store for automated tests and local prototyping.
type Store struct {
	mu            sync.RWMutex
	usersByID     map[string]identity.User
	usersByEmail  map[string]string
	invitesByHash map[string]identity.RegistrationInvite
	appsBySlug    map[string]identity.Application
	clientsByID   map[string]identity.OAuthClient
	clientsByUUID map[string]string
	secretsByUUID map[string][]identity.ClientSecret
	sessions      map[string]identity.UserSession
	families      map[string]identity.RefreshTokenFamily
	tokensByHash  map[string]identity.RefreshToken
	tokensByID    map[string]string
	revokedJTIs    map[string]identity.RevokedToken
	authAttempts   []identity.AuthenticationAttempt
	signingKeys    map[string]jwt.SigningKeyMetadata
	mfaMethods     map[string]identity.MFAMethod
	recoveryCodes  map[string][]identity.RecoveryCode
	challenges     map[string]identity.AuthChallenge
	challengeByID  map[string]string
	extIdentities  map[string]identity.ExternalIdentity
	outboxEvents   map[string]identity.OutboxEvent
	outboxOrder    []string
	permissions    map[string]identity.Permission
	permsByName    map[string]string
	roles          map[string]identity.Role
	rolesByName    map[string]string
	rolePerms      map[string]map[string]string
	userRoles      map[string]map[string]identity.RoleAssignment
	clientRoles    map[string]map[string]bool
	groups         map[string]identity.Group
	groupsByName   map[string]string
	groupMembers   map[string]map[string]bool
	groupRoles     map[string]map[string]bool
	auditLogs      []identity.AuditLog
	tenants        map[string]identity.Tenant
	tenantsBySlug  map[string]string
	userAttrs      map[string]map[string]any
	abacPolicies   map[string]identity.ABACPolicy
	webauthnCreds  map[string]identity.WebAuthnCredential
	webauthnByCID  map[string]string
	patsByID       map[string]identity.PersonalAccessToken
	patsByHash     map[string]string
	adminApprovals map[string]identity.AdminApprovalRequest
}

func NewStore() *Store {
	s := &Store{
		usersByID:     make(map[string]identity.User),
		usersByEmail:  make(map[string]string),
		invitesByHash: make(map[string]identity.RegistrationInvite),
		appsBySlug:    make(map[string]identity.Application),
		clientsByID:   make(map[string]identity.OAuthClient),
		clientsByUUID: make(map[string]string),
		secretsByUUID: make(map[string][]identity.ClientSecret),
		sessions:      make(map[string]identity.UserSession),
		families:      make(map[string]identity.RefreshTokenFamily),
		tokensByHash:  make(map[string]identity.RefreshToken),
		tokensByID:    make(map[string]string),
		revokedJTIs:   make(map[string]identity.RevokedToken),
		signingKeys:   make(map[string]jwt.SigningKeyMetadata),
		mfaMethods:    make(map[string]identity.MFAMethod),
		recoveryCodes: make(map[string][]identity.RecoveryCode),
		challenges:    make(map[string]identity.AuthChallenge),
		challengeByID: make(map[string]string),
		extIdentities: make(map[string]identity.ExternalIdentity),
		outboxEvents:  make(map[string]identity.OutboxEvent),
		permissions:   make(map[string]identity.Permission),
		permsByName:   make(map[string]string),
		roles:         make(map[string]identity.Role),
		rolesByName:   make(map[string]string),
		rolePerms:     make(map[string]map[string]string),
		userRoles:     make(map[string]map[string]identity.RoleAssignment),
		clientRoles:   make(map[string]map[string]bool),
		groups:        make(map[string]identity.Group),
		groupsByName:  make(map[string]string),
		groupMembers:  make(map[string]map[string]bool),
		groupRoles:    make(map[string]map[string]bool),
		tenants:       make(map[string]identity.Tenant),
		tenantsBySlug: make(map[string]string),
		userAttrs:      make(map[string]map[string]any),
		abacPolicies:   make(map[string]identity.ABACPolicy),
		webauthnCreds:  make(map[string]identity.WebAuthnCredential),
		webauthnByCID:  make(map[string]string),
		patsByID:       make(map[string]identity.PersonalAccessToken),
		patsByHash:     make(map[string]string),
		adminApprovals: make(map[string]identity.AdminApprovalRequest),
	}
	s.seedPhase3Defaults()
	return s
}

func (s *Store) Ping(_ context.Context) error { return nil }

func (s *Store) CreateUser(_ context.Context, user identity.User, passwordHash string) (identity.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createUserLocked(user, passwordHash)
}

func (s *Store) CreateUserWithInvite(_ context.Context, user identity.User, passwordHash, inviteTokenHash string) (identity.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	inv, ok := s.invitesByHash[inviteTokenHash]
	if !ok || inv.UsedAt != nil || !inv.ExpiresAt.After(now) || inv.NormalizedEmail != identity.NormalizeEmail(user.Email) {
		return identity.User{}, identity.ErrInvalidInvite
	}

	created, err := s.createUserLocked(user, passwordHash)
	if err != nil {
		return identity.User{}, err
	}
	inv.UsedAt = &now
	s.invitesByHash[inviteTokenHash] = inv
	return created, nil
}

func (s *Store) createUserLocked(user identity.User, passwordHash string) (identity.User, error) {
	norm := identity.NormalizeEmail(user.Email)
	if _, exists := s.usersByEmail[norm]; exists {
		return identity.User{}, identity.ErrAlreadyExists
	}
	if user.ID == "" {
		user.ID = uuid.NewString()
	}
	if user.TenantID == "" {
		user.TenantID = identity.DefaultTenantID
	}
	if user.Status == "" {
		user.Status = identity.UserStatusActive
	}
	now := time.Now().UTC()
	user.Email = strings.TrimSpace(user.Email)
	user.Normalized = norm
	user.PasswordHash = passwordHash
	user.CreatedAt = now
	user.UpdatedAt = now

	s.usersByID[user.ID] = user
	s.usersByEmail[norm] = user.ID

	out := user
	out.PasswordHash = ""
	return out, nil
}

func (s *Store) CreateRegistrationInvite(_ context.Context, inv identity.RegistrationInvite) (identity.RegistrationInvite, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inv.ID == "" {
		inv.ID = uuid.NewString()
	}
	s.invitesByHash[inv.TokenHash] = inv
	return inv, nil
}

func (s *Store) GetUserByID(_ context.Context, id string) (identity.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.usersByID[id]
	if !ok {
		return identity.User{}, identity.ErrNotFound
	}
	return u, nil
}

func (s *Store) GetUserByEmail(_ context.Context, normalizedEmail string) (identity.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.usersByEmail[identity.NormalizeEmail(normalizedEmail)]
	if !ok {
		return identity.User{}, identity.ErrNotFound
	}
	return s.usersByID[id], nil
}

func (s *Store) ListUsers(_ context.Context, limit, offset int) ([]identity.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.User, 0, len(s.usersByID))
	for _, u := range s.usersByID {
		u.PasswordHash = ""
		out = append(out, u)
	}
	if offset >= len(out) {
		return []identity.User{}, nil
	}
	end := len(out)
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	return out[offset:end], nil
}

func (s *Store) UpdateUserProfile(_ context.Context, userID, displayName, givenName, familyName string) (identity.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.usersByID[userID]
	if !ok {
		return identity.User{}, identity.ErrNotFound
	}
	u.DisplayName = displayName
	u.GivenName = givenName
	u.FamilyName = familyName
	u.UpdatedAt = time.Now().UTC()
	s.usersByID[userID] = u
	u.PasswordHash = ""
	return u, nil
}

func (s *Store) UpdateUserStatus(_ context.Context, userID string, status identity.UserStatus, _, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.usersByID[userID]
	if !ok {
		return identity.ErrNotFound
	}
	u.Status = status
	u.UpdatedAt = time.Now().UTC()
	s.usersByID[userID] = u
	return nil
}

func (s *Store) CreateApplication(_ context.Context, app identity.Application) (identity.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.appsBySlug[app.Slug]; exists {
		return identity.Application{}, identity.ErrAlreadyExists
	}
	if app.ID == "" {
		app.ID = uuid.NewString()
	}
	if app.TenantID == "" {
		app.TenantID = identity.DefaultTenantID
	}
	if app.Status == "" {
		app.Status = "active"
	}
	now := time.Now().UTC()
	app.CreatedAt = now
	app.UpdatedAt = now
	s.appsBySlug[app.Slug] = app
	return app, nil
}

func (s *Store) GetApplicationBySlug(_ context.Context, slug string) (identity.Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	app, ok := s.appsBySlug[slug]
	if !ok {
		return identity.Application{}, identity.ErrNotFound
	}
	return app, nil
}

func (s *Store) GetApplicationByID(_ context.Context, id string) (identity.Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, app := range s.appsBySlug {
		if app.ID == id {
			return app, nil
		}
	}
	return identity.Application{}, identity.ErrNotFound
}

func (s *Store) CreateClient(_ context.Context, client identity.OAuthClient, initialSecret *identity.ClientSecret) (identity.OAuthClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.clientsByID[client.ClientID]; exists {
		return identity.OAuthClient{}, identity.ErrAlreadyExists
	}
	if client.ID == "" {
		client.ID = uuid.NewString()
	}
	if client.Status == "" {
		client.Status = "active"
	}
	now := time.Now().UTC()
	client.CreatedAt = now
	client.UpdatedAt = now
	s.clientsByID[client.ClientID] = client
	s.clientsByUUID[client.ID] = client.ClientID
	if initialSecret != nil {
		sec := *initialSecret
		if sec.ID == "" {
			sec.ID = uuid.NewString()
		}
		sec.ClientUUID = client.ID
		sec.Status = "active"
		sec.CreatedAt = now
		s.secretsByUUID[client.ID] = append(s.secretsByUUID[client.ID], sec)
	}
	return client, nil
}

func (s *Store) GetClientByClientID(_ context.Context, clientID string) (identity.OAuthClient, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.clientsByID[clientID]
	if !ok {
		return identity.OAuthClient{}, identity.ErrNotFound
	}
	return c, nil
}

func (s *Store) GetClientByUUID(_ context.Context, id string) (identity.OAuthClient, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cid, ok := s.clientsByUUID[id]
	if !ok {
		return identity.OAuthClient{}, identity.ErrNotFound
	}
	return s.clientsByID[cid], nil
}

func (s *Store) ListClients(_ context.Context) ([]identity.OAuthClient, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.OAuthClient, 0, len(s.clientsByID))
	for _, c := range s.clientsByID {
		out = append(out, c)
	}
	return out, nil
}

func (s *Store) UpdateClient(_ context.Context, client identity.OAuthClient) (identity.OAuthClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.clientsByID[client.ClientID]
	if !ok {
		return identity.OAuthClient{}, identity.ErrNotFound
	}
	client.ID = existing.ID
	client.ApplicationID = existing.ApplicationID
	client.ClientType = existing.ClientType
	client.CreatedAt = existing.CreatedAt
	client.UpdatedAt = time.Now().UTC()
	s.clientsByID[client.ClientID] = client
	return client, nil
}

func (s *Store) SetClientStatus(_ context.Context, clientID, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clientsByID[clientID]
	if !ok {
		return identity.ErrNotFound
	}
	c.Status = status
	c.UpdatedAt = time.Now().UTC()
	s.clientsByID[clientID] = c
	return nil
}

func (s *Store) GetActiveClientSecrets(_ context.Context, clientUUID string) ([]identity.ClientSecret, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	var active []identity.ClientSecret
	for _, sec := range s.secretsByUUID[clientUUID] {
		if sec.Status == "active" && (sec.ExpiresAt == nil || sec.ExpiresAt.After(now)) {
			active = append(active, sec)
		}
	}
	return active, nil
}

func (s *Store) ListClientSecrets(_ context.Context, clientUUID string) ([]identity.ClientSecret, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := s.secretsByUUID[clientUUID]
	out := make([]identity.ClientSecret, len(all))
	for i, sec := range all {
		sec.SecretHash = ""
		out[i] = sec
	}
	return out, nil
}

func (s *Store) RotateClientSecret(_ context.Context, clientUUID string, newSecret identity.ClientSecret, revokePrevious bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	list := s.secretsByUUID[clientUUID]
	if revokePrevious {
		for i := range list {
			if list[i].Status == "active" {
				list[i].Status = "revoked"
				t := now
				list[i].RevokedAt = &t
			}
		}
	}
	if newSecret.ID == "" {
		newSecret.ID = uuid.NewString()
	}
	newSecret.ClientUUID = clientUUID
	newSecret.Status = "active"
	newSecret.CreatedAt = now
	s.secretsByUUID[clientUUID] = append(list, newSecret)
	return nil
}

func (s *Store) CreateSession(_ context.Context, session identity.UserSession) (identity.UserSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session.ID == "" {
		session.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	session.CreatedAt = now
	session.LastSeenAt = now
	if session.AuthTime.IsZero() {
		session.AuthTime = now
	}
	if session.ClientID == "" {
		if cid, ok := s.clientsByUUID[session.ClientUUID]; ok {
			session.ClientID = cid
		}
	}
	s.sessions[session.ID] = session
	return session, nil
}

func (s *Store) GetSession(_ context.Context, sessionID string) (identity.UserSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return identity.UserSession{}, identity.ErrNotFound
	}
	return sess, nil
}

func (s *Store) ListUserSessions(_ context.Context, userID string) ([]identity.UserSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []identity.UserSession
	for _, sess := range s.sessions {
		if sess.UserID == userID {
			out = append(out, sess)
		}
	}
	return out, nil
}

func (s *Store) TouchSession(_ context.Context, sessionID string, seenAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return identity.ErrNotFound
	}
	sess.LastSeenAt = seenAt
	s.sessions[sessionID] = sess
	return nil
}

func (s *Store) RevokeSession(_ context.Context, sessionID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if sess, ok := s.sessions[sessionID]; ok && sess.RevokedAt == nil {
		sess.RevokedAt = &now
		sess.RevokeReason = reason
		s.sessions[sessionID] = sess
	}
	for id, fam := range s.families {
		if fam.SessionID == sessionID && fam.RevokedAt == nil {
			fam.RevokedAt = &now
			s.families[id] = fam
		}
	}
	for hash, tok := range s.tokensByHash {
		if tok.SessionID == sessionID && tok.RevokedAt == nil {
			tok.RevokedAt = &now
			s.tokensByHash[hash] = tok
		}
	}
	return nil
}

func (s *Store) RevokeUserSessions(_ context.Context, userID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, sess := range s.sessions {
		if sess.UserID == userID && sess.RevokedAt == nil {
			sess.RevokedAt = &now
			sess.RevokeReason = reason
			s.sessions[id] = sess
		}
	}
	for id, fam := range s.families {
		if fam.UserID == userID && fam.RevokedAt == nil {
			fam.RevokedAt = &now
			s.families[id] = fam
		}
	}
	for hash, tok := range s.tokensByHash {
		if tok.UserID == userID && tok.RevokedAt == nil {
			tok.RevokedAt = &now
			s.tokensByHash[hash] = tok
		}
	}
	return nil
}

func (s *Store) RevokeUserClientSessions(_ context.Context, userID, clientUUID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, sess := range s.sessions {
		if sess.UserID == userID && sess.ClientUUID == clientUUID && sess.RevokedAt == nil {
			sess.RevokedAt = &now
			sess.RevokeReason = reason
			s.sessions[id] = sess
		}
	}
	for id, fam := range s.families {
		if fam.UserID == userID && fam.ClientUUID == clientUUID && fam.RevokedAt == nil {
			fam.RevokedAt = &now
			s.families[id] = fam
		}
	}
	for hash, tok := range s.tokensByHash {
		if tok.UserID == userID && tok.ClientUUID == clientUUID && tok.RevokedAt == nil {
			tok.RevokedAt = &now
			s.tokensByHash[hash] = tok
		}
	}
	return nil
}

func (s *Store) CreateRefreshTokenFamilyAndInitialToken(_ context.Context, family identity.RefreshTokenFamily, token identity.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.families[family.ID] = family
	s.tokensByHash[token.TokenHash] = token
	s.tokensByID[token.ID] = token.TokenHash
	return nil
}

func (s *Store) RotateRefreshTokenAtomic(_ context.Context, p identity.RotateRefreshParams) (identity.RotateRefreshResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rt, ok := s.tokensByHash[p.TokenHash]
	if !ok {
		return identity.RotateRefreshResult{}, identity.ErrTokenRevoked
	}
	if rt.ClientUUID != p.ExpectedClientUUID {
		return identity.RotateRefreshResult{}, identity.ErrUnauthorizedClient
	}
	if rt.DPoPJKT != "" && rt.DPoPJKT != p.ExpectedDPoPJKT {
		return identity.RotateRefreshResult{}, identity.ErrInvalidDPoP
	}
	fam, ok := s.families[rt.FamilyID]
	if !ok || fam.RevokedAt != nil || fam.CompromisedAt != nil {
		return identity.RotateRefreshResult{}, identity.ErrTokenRevoked
	}
	sess := s.sessions[rt.SessionID]

	if rt.UsedAt != nil || rt.RevokedAt != nil {
		s.revokeFamilyLocked(fam.ID, p.Now, true)
		return identity.RotateRefreshResult{Session: sess}, identity.ErrTokenReused
	}
	if !rt.ExpiresAt.After(p.Now) {
		return identity.RotateRefreshResult{}, identity.ErrTokenRevoked
	}
	if sess.ID == "" || sess.RevokedAt != nil || !sess.ExpiresAt.After(p.Now) {
		return identity.RotateRefreshResult{}, identity.ErrSessionRevoked
	}
	if cid, ok := s.clientsByUUID[rt.ClientUUID]; !ok || s.clientsByID[cid].Status != "active" {
		return identity.RotateRefreshResult{}, identity.ErrClientDisabled
	}
	user, ok := s.usersByID[rt.UserID]
	if !ok || user.Status != identity.UserStatusActive {
		return identity.RotateRefreshResult{}, identity.ErrUserNotActive
	}

	if !p.SkipRotation {
		rt.UsedAt = &p.Now
		rt.ReplacedByTokenID = &p.NewTokenID
		s.tokensByHash[p.TokenHash] = rt

		next := identity.RefreshToken{
			ID:            p.NewTokenID,
			FamilyID:      fam.ID,
			UserID:        user.ID,
			ClientUUID:    rt.ClientUUID,
			SessionID:     sess.ID,
			TokenHash:     p.NewTokenHash,
			ParentTokenID: &rt.ID,
			Scopes:        rt.Scopes,
			DPoPJKT:       rt.DPoPJKT,
			IssuedAt:      p.Now,
			ExpiresAt:     p.NewExpiresAt,
		}
		s.tokensByHash[next.TokenHash] = next
		s.tokensByID[next.ID] = next.TokenHash

		sess.LastSeenAt = p.Now
		s.sessions[sess.ID] = sess

		user.PasswordHash = ""
		return identity.RotateRefreshResult{
			RotatedToken: next,
			User:         user,
			Session:      sess,
		}, nil
	}

	sess.LastSeenAt = p.Now
	s.sessions[sess.ID] = sess
	user.PasswordHash = ""
	return identity.RotateRefreshResult{
		RotatedToken: rt,
		User:         user,
		Session:      sess,
	}, nil
}

func (s *Store) RevokeRefreshTokenByHash(_ context.Context, tokenHash, expectedClientUUID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt, ok := s.tokensByHash[tokenHash]
	if !ok {
		return identity.ErrNotFound
	}
	if expectedClientUUID != "" && rt.ClientUUID != expectedClientUUID {
		return identity.ErrUnauthorizedClient
	}
	s.revokeFamilyLocked(rt.FamilyID, time.Now().UTC(), false)
	return nil
}

func (s *Store) RevokeRefreshTokenFamily(_ context.Context, familyID string, compromised bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokeFamilyLocked(familyID, time.Now().UTC(), compromised)
	return nil
}

func (s *Store) revokeFamilyLocked(familyID string, now time.Time, compromised bool) {
	if fam, ok := s.families[familyID]; ok {
		if fam.RevokedAt == nil {
			fam.RevokedAt = &now
		}
		if compromised && fam.CompromisedAt == nil {
			fam.CompromisedAt = &now
		}
		s.families[familyID] = fam
		if compromised {
			if sess, exists := s.sessions[fam.SessionID]; exists && sess.RevokedAt == nil {
				sess.RevokedAt = &now
				sess.RevokeReason = "refresh_token_reuse_detected"
				s.sessions[fam.SessionID] = sess
			}
		}
	}
	for hash, tok := range s.tokensByHash {
		if tok.FamilyID == familyID && tok.RevokedAt == nil {
			tok.RevokedAt = &now
			s.tokensByHash[hash] = tok
		}
	}
}

func (s *Store) RevokeAccessTokenJTI(_ context.Context, revoked identity.RevokedToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedJTIs[revoked.JTI] = revoked
	return nil
}

func (s *Store) IsAccessTokenRevoked(_ context.Context, jti string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.revokedJTIs[jti]
	if !ok {
		return false, nil
	}
	return r.ExpiresAt.After(time.Now().UTC()), nil
}

func (s *Store) RecordAuthAttempt(_ context.Context, attempt identity.AuthenticationAttempt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if attempt.ID == "" {
		attempt.ID = uuid.NewString()
	}
	s.authAttempts = append(s.authAttempts, attempt)
	return nil
}

func (s *Store) UpsertSigningKeyMetadata(_ context.Context, meta jwt.SigningKeyMetadata) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signingKeys[meta.KID] = meta
	return nil
}

func (s *Store) CleanupExpiredRecords(_ context.Context, attemptRetention time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for jti, r := range s.revokedJTIs {
		if r.ExpiresAt.Before(now) {
			delete(s.revokedJTIs, jti)
		}
	}
	for hash, inv := range s.invitesByHash {
		if inv.UsedAt == nil && inv.ExpiresAt.Before(now) {
			delete(s.invitesByHash, hash)
		}
	}
	challengeCutoff := now.Add(-24 * time.Hour)
	for key, ch := range s.challenges {
		if ch.ExpiresAt.Before(challengeCutoff) {
			delete(s.challenges, key)
			delete(s.challengeByID, ch.ID)
		}
	}
	outboxCutoff := now.Add(-30 * 24 * time.Hour)
	for id, ev := range s.outboxEvents {
		if ev.Status == "published" && ev.PublishedAt != nil && ev.PublishedAt.Before(outboxCutoff) {
			delete(s.outboxEvents, id)
		}
	}
	for uid, assignments := range s.userRoles {
		for rid, a := range assignments {
			if a.ExpiresAt != nil && a.ExpiresAt.Before(now) {
				delete(assignments, rid)
			}
		}
		if len(assignments) == 0 {
			delete(s.userRoles, uid)
		}
	}
	if attemptRetention > 0 {
		cutoff := now.Add(-attemptRetention)
		kept := s.authAttempts[:0]
		for _, a := range s.authAttempts {
			if !a.CreatedAt.Before(cutoff) {
				kept = append(kept, a)
			}
		}
		s.authAttempts = kept
	}
	return nil
}
