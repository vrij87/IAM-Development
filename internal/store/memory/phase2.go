package memory

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
)

func mfaKey(userID, methodType string) string {
	return userID + ":" + methodType
}

func extKey(provider, subject string) string {
	return provider + ":" + subject
}

func (s *Store) UpsertPendingMFAMethod(_ context.Context, m identity.MFAMethod) (identity.MFAMethod, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	if m.KeyVersion <= 0 {
		m.KeyVersion = 1
	}
	now := time.Now().UTC()
	m.Status = "pending"
	m.LastUsedStep = 0
	m.ConfirmedAt = nil
	m.CreatedAt = now
	m.UpdatedAt = now
	s.mfaMethods[mfaKey(m.UserID, m.MethodType)] = m
	return m, nil
}

func (s *Store) GetMFAMethod(_ context.Context, userID, methodType string) (identity.MFAMethod, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.mfaMethods[mfaKey(userID, methodType)]
	if !ok {
		return identity.MFAMethod{}, identity.ErrNotFound
	}
	return m, nil
}

func (s *Store) ActivateMFAMethodAndSetRecoveryCodes(_ context.Context, userID, methodType string, step int64, codeHashes []string, outbox *identity.OutboxEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := mfaKey(userID, methodType)
	m, ok := s.mfaMethods[k]
	if !ok {
		return identity.ErrNotFound
	}
	now := time.Now().UTC()
	m.Status = "active"
	m.LastUsedStep = step
	m.ConfirmedAt = &now
	m.UpdatedAt = now
	s.mfaMethods[k] = m

	s.setRecoveryCodesLocked(userID, codeHashes, now)
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return nil
}

func (s *Store) UpdateMFALastUsedStep(_ context.Context, userID, methodType string, step int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := mfaKey(userID, methodType)
	m, ok := s.mfaMethods[k]
	if !ok || m.Status != "active" || m.LastUsedStep >= step {
		return false, nil
	}
	m.LastUsedStep = step
	m.UpdatedAt = time.Now().UTC()
	s.mfaMethods[k] = m
	return true, nil
}

func (s *Store) DisableMFAMethod(_ context.Context, userID, methodType string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.mfaMethods, mfaKey(userID, methodType))
	delete(s.recoveryCodes, userID)
	return nil
}

func (s *Store) ReplaceRecoveryCodes(_ context.Context, userID string, codeHashes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setRecoveryCodesLocked(userID, codeHashes, time.Now().UTC())
	return nil
}

func (s *Store) setRecoveryCodesLocked(userID string, codeHashes []string, now time.Time) {
	codes := make([]identity.RecoveryCode, 0, len(codeHashes))
	for _, h := range codeHashes {
		codes = append(codes, identity.RecoveryCode{
			ID:        uuid.NewString(),
			UserID:    userID,
			CodeHash:  h,
			CreatedAt: now,
		})
	}
	s.recoveryCodes[userID] = codes
}

func (s *Store) ConsumeRecoveryCode(_ context.Context, userID, codeHash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.recoveryCodes[userID]
	now := time.Now().UTC()
	for i := range list {
		if list[i].CodeHash == codeHash && list[i].UsedAt == nil {
			list[i].UsedAt = &now
			s.recoveryCodes[userID] = list
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) CreateChallengeWithOutbox(_ context.Context, ch identity.AuthChallenge, invalidatePriorForUser bool, outbox *identity.OutboxEvent) (identity.AuthChallenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch.ID == "" {
		ch.ID = uuid.NewString()
	}
	if invalidatePriorForUser && ch.UserID != nil {
		now := time.Now().UTC()
		for k, existing := range s.challenges {
			if existing.ChallengeType == ch.ChallengeType && existing.UserID != nil && *existing.UserID == *ch.UserID && existing.ConsumedAt == nil {
				existing.ConsumedAt = &now
				s.challenges[k] = existing
			}
		}
	}
	key := string(ch.ChallengeType) + ":" + ch.TokenHash
	s.challenges[key] = ch
	s.challengeByID[ch.ID] = key
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return ch, nil
}

func (s *Store) GetChallengeByHash(_ context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ch, ok := s.challenges[string(chType)+":"+tokenHash]
	if !ok {
		return identity.AuthChallenge{}, identity.ErrNotFound
	}
	return ch, nil
}

func (s *Store) IncrementChallengeAttempts(_ context.Context, id string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.challengeByID[id]
	if !ok {
		return 0, identity.ErrNotFound
	}
	ch := s.challenges[key]
	ch.Attempts++
	s.challenges[key] = ch
	return ch.Attempts, nil
}

func (s *Store) ConsumeChallenge(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.challengeByID[id]
	if !ok {
		return identity.ErrChallengeInvalid
	}
	ch := s.challenges[key]
	if ch.ConsumedAt != nil {
		return identity.ErrChallengeInvalid
	}
	now := time.Now().UTC()
	ch.ConsumedAt = &now
	s.challenges[key] = ch
	return nil
}

func (s *Store) ResetPasswordWithChallenge(_ context.Context, challengeID, userID, newPasswordHash string, outbox *identity.OutboxEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.challengeByID[challengeID]
	if !ok {
		return identity.ErrChallengeInvalid
	}
	ch := s.challenges[key]
	now := time.Now().UTC()
	if ch.ConsumedAt != nil || !ch.ExpiresAt.After(now) {
		return identity.ErrChallengeInvalid
	}
	ch.ConsumedAt = &now
	s.challenges[key] = ch

	u, ok := s.usersByID[userID]
	if !ok {
		return identity.ErrNotFound
	}
	u.PasswordHash = newPasswordHash
	u.UpdatedAt = now
	s.usersByID[userID] = u

	for id, sess := range s.sessions {
		if sess.UserID == userID && sess.RevokedAt == nil {
			sess.RevokedAt = &now
			sess.RevokeReason = "password_reset"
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
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return nil
}

func (s *Store) UpdateUserPassword(_ context.Context, userID, keepSessionID, newPasswordHash string, outbox *identity.OutboxEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	u, ok := s.usersByID[userID]
	if !ok {
		return identity.ErrNotFound
	}
	u.PasswordHash = newPasswordHash
	u.UpdatedAt = now
	s.usersByID[userID] = u

	for id, sess := range s.sessions {
		if sess.UserID == userID && sess.ID != keepSessionID && sess.RevokedAt == nil {
			sess.RevokedAt = &now
			sess.RevokeReason = "password_changed"
			s.sessions[id] = sess
		}
	}
	for id, fam := range s.families {
		if fam.UserID == userID && fam.RevokedAt == nil {
			// Revoke refresh families unless attached only to keepSessionID
			keepFam := false
			if keepSessionID != "" {
				for _, tok := range s.tokensByHash {
					if tok.FamilyID == id && tok.SessionID == keepSessionID {
						keepFam = true
						break
					}
				}
			}
			if !keepFam {
				fam.RevokedAt = &now
				s.families[id] = fam
			}
		}
	}
	for hash, tok := range s.tokensByHash {
		if tok.UserID == userID && tok.SessionID != keepSessionID && tok.RevokedAt == nil {
			tok.RevokedAt = &now
			s.tokensByHash[hash] = tok
		}
	}
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return nil
}

func (s *Store) UpgradeSessionAMR(_ context.Context, sessionID string, addAMR []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return identity.ErrNotFound
	}
	seen := make(map[string]bool, len(sess.AMR))
	for _, a := range sess.AMR {
		seen[a] = true
	}
	for _, a := range addAMR {
		if a != "" && !seen[a] {
			seen[a] = true
			sess.AMR = append(sess.AMR, a)
		}
	}
	sess.AuthTime = time.Now().UTC()
	s.sessions[sessionID] = sess
	return nil
}

func (s *Store) VerifyEmailWithChallenge(_ context.Context, challengeID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.challengeByID[challengeID]
	if !ok {
		return identity.ErrChallengeInvalid
	}
	ch := s.challenges[key]
	now := time.Now().UTC()
	if ch.ConsumedAt != nil || !ch.ExpiresAt.After(now) {
		return identity.ErrChallengeInvalid
	}
	ch.ConsumedAt = &now
	s.challenges[key] = ch

	u, ok := s.usersByID[userID]
	if !ok {
		return identity.ErrNotFound
	}
	u.EmailVerified = true
	u.UpdatedAt = now
	s.usersByID[userID] = u
	return nil
}

func (s *Store) UpsertIdentityProvider(_ context.Context, _ identity.IdentityProviderRecord) error {
	return nil
}

func (s *Store) GetExternalIdentity(_ context.Context, provider, subject string) (identity.ExternalIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ext, ok := s.extIdentities[extKey(provider, subject)]
	if !ok {
		return identity.ExternalIdentity{}, identity.ErrNotFound
	}
	return ext, nil
}

func (s *Store) ListExternalIdentities(_ context.Context, userID string) ([]identity.ExternalIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []identity.ExternalIdentity
	for _, ext := range s.extIdentities {
		if ext.UserID == userID {
			out = append(out, ext)
		}
	}
	return out, nil
}

func (s *Store) LinkExternalIdentity(_ context.Context, ext identity.ExternalIdentity) (identity.ExternalIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := extKey(ext.Provider, ext.ProviderSubject)
	if _, exists := s.extIdentities[k]; exists {
		return identity.ExternalIdentity{}, identity.ErrAlreadyExists
	}
	for _, existing := range s.extIdentities {
		if existing.UserID == ext.UserID && existing.Provider == ext.Provider {
			return identity.ExternalIdentity{}, identity.ErrAlreadyExists
		}
	}
	if ext.ID == "" {
		ext.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	ext.CreatedAt = now
	ext.UpdatedAt = now
	s.extIdentities[k] = ext
	return ext, nil
}

func (s *Store) UnlinkExternalIdentity(_ context.Context, userID, provider string, outbox *identity.OutboxEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	targetKey := ""
	otherCount := 0
	for k, ext := range s.extIdentities {
		if ext.UserID != userID {
			continue
		}
		if ext.Provider == provider {
			targetKey = k
		} else {
			otherCount++
		}
	}
	if targetKey == "" {
		return identity.ErrNotFound
	}
	u := s.usersByID[userID]
	if u.PasswordHash == "" && otherCount == 0 {
		return fmt.Errorf("%w: cannot unlink your only authentication method without setting a password first", identity.ErrValidation)
	}
	delete(s.extIdentities, targetKey)
	if outbox != nil {
		s.insertOutboxLocked(*outbox)
	}
	return nil
}

func (s *Store) CreateSocialUser(_ context.Context, user identity.User, ext identity.ExternalIdentity, outbox *identity.OutboxEvent) (identity.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := extKey(ext.Provider, ext.ProviderSubject)
	if _, exists := s.extIdentities[k]; exists {
		return identity.User{}, identity.ErrAlreadyExists
	}
	created, err := s.createUserLocked(user, "")
	if err != nil {
		return identity.User{}, err
	}
	if ext.ID == "" {
		ext.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	ext.UserID = created.ID
	ext.CreatedAt = now
	ext.UpdatedAt = now
	s.extIdentities[k] = ext
	if outbox != nil {
		outbox.AggregateID = created.ID
		s.insertOutboxLocked(*outbox)
	}
	return created, nil
}

func (s *Store) InsertOutboxEvent(_ context.Context, ev identity.OutboxEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.insertOutboxLocked(ev)
	return nil
}

func (s *Store) insertOutboxLocked(ev identity.OutboxEvent) {
	now := time.Now().UTC()
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = now
	}
	if ev.Status == "" {
		ev.Status = "pending"
	}
	if ev.NextRetryAt.IsZero() {
		ev.NextRetryAt = now
	}
	s.outboxEvents[ev.ID] = ev
	s.outboxOrder = append(s.outboxOrder, ev.ID)
}

func (s *Store) FetchAndLockOutboxBatch(_ context.Context, limit int, leaseDuration time.Duration) ([]identity.OutboxEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	if leaseDuration <= 0 {
		leaseDuration = 30 * time.Second
	}
	now := time.Now().UTC()
	leaseUntil := now.Add(leaseDuration)
	var out []identity.OutboxEvent
	for _, id := range s.outboxOrder {
		ev, exists := s.outboxEvents[id]
		if !exists {
			continue
		}
		if ev.Status == "pending" && !ev.NextRetryAt.After(now) && (ev.LockedUntil == nil || ev.LockedUntil.Before(now)) {
			t := leaseUntil
			ev.LockedUntil = &t
			s.outboxEvents[id] = ev
			out = append(out, ev)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *Store) MarkOutboxPublished(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.outboxEvents[id]
	if !ok {
		return identity.ErrNotFound
	}
	now := time.Now().UTC()
	ev.Status = "published"
	ev.PublishedAt = &now
	ev.LockedUntil = nil
	ev.Attempts++
	s.outboxEvents[id] = ev
	return nil
}

func (s *Store) MarkOutboxFailed(_ context.Context, id, errMsg string, maxAttempts int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxAttempts <= 0 {
		maxAttempts = 10
	}
	ev, ok := s.outboxEvents[id]
	if !ok {
		return identity.ErrNotFound
	}
	ev.Attempts++
	ev.LastError = errMsg
	ev.LockedUntil = nil
	now := time.Now().UTC()
	if ev.Attempts >= maxAttempts {
		ev.Status = "dead_letter"
	} else {
		ev.Status = "pending"
		shift := ev.Attempts - 1
		if shift > 8 {
			shift = 8
		}
		backoff := (5 * time.Second) << shift
		if backoff > 15*time.Minute {
			backoff = 15 * time.Minute
		}
		ev.NextRetryAt = now.Add(backoff)
	}
	s.outboxEvents[id] = ev
	return nil
}

func (s *Store) ListDeadLetterOutbox(_ context.Context, limit int) ([]identity.OutboxEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var out []identity.OutboxEvent
	for i := len(s.outboxOrder) - 1; i >= 0; i-- {
		id := s.outboxOrder[i]
		ev, ok := s.outboxEvents[id]
		if ok && ev.Status == "dead_letter" {
			out = append(out, ev)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *Store) RequeueDeadLetterOutbox(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.outboxEvents[id]
	if !ok || ev.Status != "dead_letter" {
		return identity.ErrNotFound
	}
	ev.Status = "pending"
	ev.Attempts = 0
	ev.LockedUntil = nil
	ev.LastError = ""
	ev.NextRetryAt = time.Now().UTC()
	s.outboxEvents[id] = ev
	return nil
}
