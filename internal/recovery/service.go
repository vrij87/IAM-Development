package recovery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/notifications"
	"github.com/org/identity-service/pkg/cryptography"
)

const (
	minPasswordLength = 8
	maxPasswordLength = 256
)

type Service struct {
	store          identity.Store
	passwordHasher *cryptography.PasswordHasher
	tokenHasher    *cryptography.TokenHasher
	rateLimiter    cache.RateLimiter
	revCache       cache.RevocationCache
	emailSender    notifications.EmailSender
	resetTTL       time.Duration
	verifyTTL      time.Duration
	sessionTTL     time.Duration
	accessTokenTTL time.Duration
}

// SetEmailSender attaches a transactional email sender for password reset and verification links.
func (s *Service) SetEmailSender(sender notifications.EmailSender) {
	s.emailSender = sender
}

func NewService(
	store identity.Store,
	passwordHasher *cryptography.PasswordHasher,
	tokenHasher *cryptography.TokenHasher,
	rateLimiter cache.RateLimiter,
	revCache cache.RevocationCache,
	resetTTL time.Duration,
	verifyTTL time.Duration,
	sessionTTL time.Duration,
	accessTokenTTL time.Duration,
) *Service {
	if resetTTL <= 0 {
		resetTTL = 15 * time.Minute
	}
	if verifyTTL <= 0 {
		verifyTTL = 24 * time.Hour
	}
	return &Service{
		store:          store,
		passwordHasher: passwordHasher,
		tokenHasher:    tokenHasher,
		rateLimiter:    rateLimiter,
		revCache:       revCache,
		resetTTL:       resetTTL,
		verifyTTL:      verifyTTL,
		sessionTTL:     sessionTTL,
		accessTokenTTL: accessTokenTTL,
	}
}

// RequestPasswordReset invalidates prior unconsumed reset challenges for the user and
// creates a new opaque reset challenge + transactional outbox event.
func (s *Service) RequestPasswordReset(ctx context.Context, email, ipAddress, userAgent string) (string, error) {
	normEmail := identity.NormalizeEmail(email)
	if s.rateLimiter != nil {
		if ipAddress != "" {
			if ok, _, err := s.rateLimiter.Allow(ctx, "pwd_reset:ip:"+ipAddress, 5, 15*time.Minute); err == nil && !ok {
				return "", identity.ErrRateLimited
			}
		}
		if normEmail != "" {
			if ok, _, err := s.rateLimiter.Allow(ctx, "pwd_reset:acct:"+normEmail, 3, 15*time.Minute); err == nil && !ok {
				return "", identity.ErrRateLimited
			}
		}
	}

	user, err := s.store.GetUserByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return "", nil
		}
		return "", err
	}
	if user.Status != identity.UserStatusActive {
		return "", nil
	}

	raw, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	exp := now.Add(s.resetTTL)
	chID := uuid.NewString()

	ch := identity.AuthChallenge{
		ID:            chID,
		ChallengeType: identity.ChallengePasswordReset,
		TokenHash:     s.tokenHasher.HashChallengeToken(raw),
		UserID:        &user.ID,
		IPAddress:     ipAddress,
		UserAgent:     userAgent,
		MaxAttempts:   3,
		ExpiresAt:     exp,
		CreatedAt:     now,
	}

	ev := events.NewEvent(events.EventUserPasswordResetRequested, user.ID, map[string]any{
		"user_id":      user.ID,
		"email":        user.Email,
		"challenge_id": chID,
		"expires_at":   exp,
	})

	if _, err := s.store.CreateChallengeWithOutbox(ctx, ch, true, &ev); err != nil {
		return "", err
	}
	if s.emailSender != nil {
		if err := s.emailSender.SendPasswordReset(ctx, user.Email, raw, exp); err != nil {
			return "", err
		}
	}
	return raw, nil
}

// ResetPassword validates the single-use reset token, rejects reusing the current password,
// updates the password hash, revokes all active sessions and JWTs, and emits user.password_changed.v1.
func (s *Service) ResetPassword(ctx context.Context, resetToken, newPassword string) error {
	if resetToken == "" {
		return identity.ErrChallengeInvalid
	}
	if len(newPassword) < minPasswordLength {
		return fmt.Errorf("%w: password must be at least %d characters", identity.ErrValidation, minPasswordLength)
	}
	if len(newPassword) > maxPasswordLength {
		return fmt.Errorf("%w: password must not exceed %d bytes", identity.ErrValidation, maxPasswordLength)
	}

	hash := s.tokenHasher.HashChallengeToken(resetToken)
	ch, err := s.store.GetChallengeByHash(ctx, identity.ChallengePasswordReset, hash)
	if err != nil {
		return identity.ErrChallengeInvalid
	}
	now := time.Now().UTC()
	if ch.ConsumedAt != nil || !ch.ExpiresAt.After(now) || ch.UserID == nil {
		return identity.ErrChallengeInvalid
	}

	user, err := s.store.GetUserByID(ctx, *ch.UserID)
	if err != nil {
		return identity.ErrChallengeInvalid
	}
	if len(newPassword) < 8 || len(newPassword) > 256 || strings.EqualFold(strings.TrimSpace(newPassword), strings.TrimSpace(user.Email)) {
		return fmt.Errorf("%w: password does not meet strength requirements", identity.ErrValidation)
	}
	switch strings.ToLower(strings.TrimSpace(newPassword)) {
	case "password", "password1", "password123", "12345678", "123456789", "qwerty123", "admin123", "letmein1", "welcome1":
		return fmt.Errorf("%w: password is too common or compromised", identity.ErrValidation)
	}
	if user.PasswordHash != "" {
		if same, verifyErr := s.passwordHasher.VerifyContext(ctx, newPassword, user.PasswordHash); verifyErr == nil && same {
			return fmt.Errorf("%w: new password must differ from current password", identity.ErrValidation)
		}
	}

	pwHash, err := s.passwordHasher.HashContext(ctx, newPassword)
	if err != nil {
		return err
	}

	activeSessions, _ := s.store.ListUserSessions(ctx, *ch.UserID)
	ev := events.NewEvent(events.EventUserPasswordChanged, *ch.UserID, map[string]any{
		"user_id":    *ch.UserID,
		"reason":     "password_reset",
		"changed_at": now,
	})

	if err := s.store.ResetPasswordWithChallenge(ctx, ch.ID, *ch.UserID, pwHash, &ev); err != nil {
		return err
	}

	if s.revCache != nil {
		for _, sess := range activeSessions {
			s.revCache.MarkSessionRevoked(ctx, sess.ID, s.sessionTTL)
		}
		ttl := s.accessTokenTTL
		if ttl <= 0 {
			ttl = time.Hour
		}
		s.revCache.SetUserRevokedAfter(ctx, *ch.UserID, now, ttl)
	}
	return nil
}

// RequestEmailVerification invalidates prior unconsumed verification challenges and creates a new one + outbox event.
func (s *Service) RequestEmailVerification(ctx context.Context, userID, ipAddress, userAgent string) (string, error) {
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		return "", err
	}
	if user.EmailVerified {
		return "", fmt.Errorf("%w: email is already verified", identity.ErrAlreadyExists)
	}

	raw, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	exp := now.Add(s.verifyTTL)
	chID := uuid.NewString()

	ch := identity.AuthChallenge{
		ID:            chID,
		ChallengeType: identity.ChallengeEmailVerification,
		TokenHash:     s.tokenHasher.HashChallengeToken(raw),
		UserID:        &user.ID,
		IPAddress:     ipAddress,
		UserAgent:     userAgent,
		MaxAttempts:   3,
		ExpiresAt:     exp,
		CreatedAt:     now,
	}

	ev := events.NewEvent(events.EventUserEmailVerificationRequested, user.ID, map[string]any{
		"user_id":      user.ID,
		"email":        user.Email,
		"challenge_id": chID,
		"expires_at":   exp,
	})

	if _, err := s.store.CreateChallengeWithOutbox(ctx, ch, true, &ev); err != nil {
		return "", err
	}
	if s.emailSender != nil {
		if err := s.emailSender.SendEmailVerification(ctx, user.Email, raw, exp); err != nil {
			return "", err
		}
	}
	return raw, nil
}

// ConfirmEmailVerification validates the opaque verification token and marks the user's primary email verified.
func (s *Service) ConfirmEmailVerification(ctx context.Context, verifyToken string) error {
	if verifyToken == "" {
		return identity.ErrChallengeInvalid
	}
	hash := s.tokenHasher.HashChallengeToken(verifyToken)
	ch, err := s.store.GetChallengeByHash(ctx, identity.ChallengeEmailVerification, hash)
	if err != nil {
		return identity.ErrChallengeInvalid
	}
	now := time.Now().UTC()
	if ch.ConsumedAt != nil || !ch.ExpiresAt.After(now) || ch.UserID == nil {
		return identity.ErrChallengeInvalid
	}
	return s.store.VerifyEmailWithChallenge(ctx, ch.ID, *ch.UserID)
}
