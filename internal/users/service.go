package users

import (
	"context"
	"fmt"
	"net/mail"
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

type RegisterInput struct {
	TenantID    string
	Email       string
	Password    string
	DisplayName string
	GivenName   string
	FamilyName  string
	InviteToken string
}

type Service struct {
	store          identity.Store
	hasher         *cryptography.PasswordHasher
	tokenHasher    *cryptography.TokenHasher
	revCache       cache.RevocationCache
	emailSender    notifications.EmailSender
	accessTokenTTL time.Duration
}

// SetEmailSender attaches a transactional email sender for invite delivery.
func (s *Service) SetEmailSender(sender notifications.EmailSender) {
	s.emailSender = sender
}

func NewService(
	store identity.Store,
	hasher *cryptography.PasswordHasher,
	tokenHasher *cryptography.TokenHasher,
	revCache cache.RevocationCache,
	accessTokenTTL time.Duration,
) *Service {
	return &Service{
		store:          store,
		hasher:         hasher,
		tokenHasher:    tokenHasher,
		revCache:       revCache,
		accessTokenTTL: accessTokenTTL,
	}
}

func validateBareEmail(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 320 || strings.ContainsAny(trimmed, "<> \t\r\n") {
		return "", fmt.Errorf("%w: valid bare email address is required", identity.ErrValidation)
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Name != "" || addr.Address != trimmed {
		return "", fmt.Errorf("%w: valid bare email address is required", identity.ErrValidation)
	}
	return trimmed, nil
}

func (s *Service) Register(ctx context.Context, in RegisterInput) (identity.User, error) {
	u, hash, err := s.prepareUser(ctx, in)
	if err != nil {
		return identity.User{}, err
	}
	created, err := s.store.CreateUser(ctx, u, hash)
	if err != nil {
		return identity.User{}, err
	}
	_ = s.store.InsertOutboxEvent(ctx, events.NewEvent(events.EventUserRegistered, created.ID, map[string]any{
		"user_id": created.ID,
		"email":   created.Email,
	}))
	return created, nil
}

func (s *Service) RegisterWithInvite(ctx context.Context, in RegisterInput) (identity.User, error) {
	if strings.TrimSpace(in.InviteToken) == "" {
		return identity.User{}, identity.ErrInvalidInvite
	}
	u, hash, err := s.prepareUser(ctx, in)
	if err != nil {
		return identity.User{}, err
	}
	inviteHash := s.tokenHasher.HashInviteToken(in.InviteToken)
	created, err := s.store.CreateUserWithInvite(ctx, u, hash, inviteHash)
	if err != nil {
		return identity.User{}, err
	}
	_ = s.store.InsertOutboxEvent(ctx, events.NewEvent(events.EventUserRegistered, created.ID, map[string]any{
		"user_id": created.ID,
		"email":   created.Email,
	}))
	return created, nil
}

func (s *Service) CreateInvite(ctx context.Context, email, invitedBy string, ttl time.Duration) (string, identity.RegistrationInvite, error) {
	cleanEmail, err := validateBareEmail(email)
	if err != nil {
		return "", identity.RegistrationInvite{}, err
	}
	raw, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return "", identity.RegistrationInvite{}, err
	}
	now := time.Now().UTC()
	inv := identity.RegistrationInvite{
		ID:              uuid.NewString(),
		NormalizedEmail: identity.NormalizeEmail(cleanEmail),
		TokenHash:       s.tokenHasher.HashInviteToken(raw),
		InvitedBy:       invitedBy,
		ExpiresAt:       now.Add(ttl),
		CreatedAt:       now,
	}
	created, err := s.store.CreateRegistrationInvite(ctx, inv)
	if err != nil {
		return "", identity.RegistrationInvite{}, err
	}
	if s.emailSender != nil {
		_ = s.emailSender.SendInvite(ctx, cleanEmail, raw, inv.ExpiresAt)
	}
	return raw, created, nil
}

// ValidatePasswordStrength enforces length limits and rejects trivially weak or compromised passwords.
func ValidatePasswordStrength(email, password string) error {
	if len(password) < minPasswordLength {
		return fmt.Errorf("%w: password must be at least %d characters", identity.ErrValidation, minPasswordLength)
	}
	if len(password) > maxPasswordLength {
		return fmt.Errorf("%w: password must not exceed %d bytes", identity.ErrValidation, maxPasswordLength)
	}
	lower := strings.ToLower(strings.TrimSpace(password))
	if lower == "" {
		return fmt.Errorf("%w: password cannot be blank whitespace", identity.ErrValidation)
	}
	if email != "" {
		normEmail := strings.ToLower(strings.TrimSpace(email))
		local := strings.SplitN(normEmail, "@", 2)[0]
		if lower == normEmail || (len(local) >= 4 && lower == local) {
			return fmt.Errorf("%w: password must not match your email address", identity.ErrValidation)
		}
	}
	switch lower {
	case "password", "password1", "password123", "12345678", "123456789", "1234567890",
		"qwerty123", "admin123", "letmein1", "welcome1", "changeme", "iloveyou":
		return fmt.Errorf("%w: password is too common or compromised", identity.ErrValidation)
	}
	return nil
}

func (s *Service) prepareUser(ctx context.Context, in RegisterInput) (identity.User, string, error) {
	email, err := validateBareEmail(in.Email)
	if err != nil {
		return identity.User{}, "", err
	}
	if err := ValidatePasswordStrength(email, in.Password); err != nil {
		return identity.User{}, "", err
	}

	hash, err := s.hasher.HashContext(ctx, in.Password)
	if err != nil {
		return identity.User{}, "", err
	}

	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = strings.TrimSpace(in.GivenName + " " + in.FamilyName)
	}
	if displayName == "" {
		displayName = strings.Split(email, "@")[0]
	}

	tenantID := strings.TrimSpace(in.TenantID)
	if tenantID == "" {
		tenantID = identity.DefaultTenantID
	} else {
		if t, err := s.store.GetTenantByID(ctx, tenantID); err == nil {
			tenantID = t.ID
		} else if t, err := s.store.GetTenantBySlug(ctx, tenantID); err == nil {
			tenantID = t.ID
		} else {
			return identity.User{}, "", fmt.Errorf("%w: tenant %q", identity.ErrNotFound, tenantID)
		}
	}

	u := identity.User{
		ID:          uuid.NewString(),
		TenantID:    tenantID,
		Status:      identity.UserStatusActive,
		Email:       email,
		DisplayName: displayName,
		GivenName:   strings.TrimSpace(in.GivenName),
		FamilyName:  strings.TrimSpace(in.FamilyName),
	}
	return u, hash, nil
}

func (s *Service) GetByID(ctx context.Context, id string) (identity.User, error) {
	u, err := s.store.GetUserByID(ctx, id)
	if err != nil {
		return identity.User{}, err
	}
	u.PasswordHash = ""
	return u, nil
}

func (s *Service) UpdateProfile(ctx context.Context, userID, displayName, givenName, familyName string) (identity.User, error) {
	u, err := s.store.UpdateUserProfile(ctx, userID, strings.TrimSpace(displayName), strings.TrimSpace(givenName), strings.TrimSpace(familyName))
	if err != nil {
		return identity.User{}, err
	}
	u.PasswordHash = ""
	return u, nil
}

// ChangePassword verifies currentPassword, enforces strength checks, updates the password hash,
// and revokes all other active sessions (keeping keepSessionID alive unless empty).
func (s *Service) ChangePassword(ctx context.Context, userID, keepSessionID, currentPassword, newPassword string) error {
	u, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if u.PasswordHash == "" {
		return fmt.Errorf("%w: account uses external identity login and has no local password set", identity.ErrValidation)
	}
	ok, err := s.hasher.VerifyContext(ctx, currentPassword, u.PasswordHash)
	if err != nil {
		return err
	}
	if !ok {
		return identity.ErrInvalidCredentials
	}
	if currentPassword == newPassword {
		return fmt.Errorf("%w: new password must differ from current password", identity.ErrValidation)
	}
	if err := ValidatePasswordStrength(u.Email, newPassword); err != nil {
		return err
	}
	newHash, err := s.hasher.HashContext(ctx, newPassword)
	if err != nil {
		return err
	}

	activeSessions, _ := s.store.ListUserSessions(ctx, userID)
	now := time.Now().UTC()
	ev := events.NewEvent(events.EventUserPasswordChanged, userID, map[string]any{
		"user_id":    userID,
		"reason":     "self_service_change",
		"changed_at": now,
	})
	if err := s.store.UpdateUserPassword(ctx, userID, keepSessionID, newHash, &ev); err != nil {
		return err
	}
	if s.revCache != nil {
		for _, sess := range activeSessions {
			if sess.ID != keepSessionID {
				s.revCache.MarkSessionRevoked(ctx, sess.ID, 24*time.Hour)
			}
		}
		if keepSessionID == "" {
			ttl := s.accessTokenTTL
			if ttl <= 0 {
				ttl = time.Hour
			}
			s.revCache.SetUserRevokedAfter(ctx, userID, now, ttl)
		}
	}
	return nil
}

func (s *Service) ListUsers(ctx context.Context, limit, offset int) ([]identity.User, error) {
	return s.store.ListUsers(ctx, limit, offset)
}

func (s *Service) UpdateStatus(ctx context.Context, userID string, status identity.UserStatus, reason, changedBy string) error {
	if status != identity.UserStatusActive && status != identity.UserStatusSuspended && status != identity.UserStatusDisabled {
		return fmt.Errorf("%w: invalid user status", identity.ErrValidation)
	}
	if err := s.store.UpdateUserStatus(ctx, userID, status, reason, changedBy); err != nil {
		return err
	}
	if status != identity.UserStatusActive {
		if s.revCache != nil {
			ttl := s.accessTokenTTL
			if ttl <= 0 {
				ttl = time.Hour
			}
			s.revCache.SetUserRevokedAfter(ctx, userID, time.Now().UTC(), ttl)
		}
		return s.store.RevokeUserSessions(ctx, userID, "user_status_"+string(status))
	}
	return nil
}
