package mfa

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	recoveryAlphabet          = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	defaultTOTPPeriod         = 30 * time.Second
	defaultTOTPValidityWindow = 5 * time.Minute
)

type EnrollResult struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioning_uri"`
	MethodType      string `json:"method_type"`
	ValidWindowSec  int64  `json:"valid_window_seconds"`
}

type Service struct {
	store              identity.Store
	revCache           cache.RevocationCache
	cipher             *cryptography.EnvelopeCipher
	tokenHasher        *cryptography.TokenHasher
	issuerName         string
	codeCount          int
	sessionTTL         time.Duration
	accessTokenTTL     time.Duration
	totpPeriod         time.Duration
	totpValidityWindow time.Duration
}

func NewService(
	store identity.Store,
	revCache cache.RevocationCache,
	cipher *cryptography.EnvelopeCipher,
	tokenHasher *cryptography.TokenHasher,
	issuerName string,
	recoveryCodeCount int,
	sessionTTL time.Duration,
	accessTokenTTL time.Duration,
	totpPeriod time.Duration,
	totpValidityWindow time.Duration,
) *Service {
	if issuerName == "" {
		issuerName = "Organization Identity"
	}
	if recoveryCodeCount <= 0 {
		recoveryCodeCount = 8
	}
	if totpPeriod <= 0 {
		totpPeriod = defaultTOTPPeriod
	}
	if totpValidityWindow < totpPeriod {
		totpValidityWindow = defaultTOTPValidityWindow
	}
	return &Service{
		store:              store,
		revCache:           revCache,
		cipher:             cipher,
		tokenHasher:        tokenHasher,
		issuerName:         issuerName,
		codeCount:          recoveryCodeCount,
		sessionTTL:         sessionTTL,
		accessTokenTTL:     accessTokenTTL,
		totpPeriod:         totpPeriod,
		totpValidityWindow: totpValidityWindow,
	}
}

func (s *Service) IsEnabled(ctx context.Context, userID string) (bool, error) {
	m, err := s.store.GetMFAMethod(ctx, userID, "totp")
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return m.Status == "active", nil
}

// EnrollTOTP generates a new TOTP seed, encrypts it with the active key_version + userID AAD, and stores it as pending.
func (s *Service) EnrollTOTP(ctx context.Context, user identity.User, label string) (EnrollResult, error) {
	if existing, err := s.store.GetMFAMethod(ctx, user.ID, "totp"); err == nil && existing.Status == "active" {
		return EnrollResult{}, fmt.Errorf("%w: TOTP MFA is already active", identity.ErrAlreadyExists)
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.issuerName,
		AccountName: user.Email,
		Algorithm:   otp.AlgorithmSHA1,
		Digits:      otp.DigitsSix,
		Period:      uint(s.totpPeriod.Seconds()),
	})
	if err != nil {
		return EnrollResult{}, fmt.Errorf("generate totp key: %w", err)
	}

	keyVer, encSecret, err := s.cipher.EncryptWithVersion(user.ID, key.Secret())
	if err != nil {
		return EnrollResult{}, err
	}

	now := time.Now().UTC()
	_, err = s.store.UpsertPendingMFAMethod(ctx, identity.MFAMethod{
		ID:              uuid.NewString(),
		UserID:          user.ID,
		MethodType:      "totp",
		Label:           strings.TrimSpace(label),
		EncryptedSecret: encSecret,
		KeyVersion:      keyVer,
		Status:          "pending",
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		return EnrollResult{}, err
	}

	return EnrollResult{
		Secret:          key.Secret(),
		ProvisioningURI: key.URL(),
		MethodType:      "totp",
		ValidWindowSec:  int64(s.totpValidityWindow.Seconds()),
	}, nil
}

// ConfirmTOTP verifies the initial TOTP code (within the configured validity window), activates MFA,
// records the exact matched TOTP step, revokes any other pre-MFA sessions, and emits user.mfa_enabled.v1.
func (s *Service) ConfirmTOTP(ctx context.Context, userID, currentSessionID, code string) ([]string, error) {
	method, err := s.store.GetMFAMethod(ctx, userID, "totp")
	if err != nil {
		return nil, err
	}
	if method.Status == "active" {
		return nil, fmt.Errorf("%w: TOTP MFA is already active", identity.ErrAlreadyExists)
	}

	secret, err := s.cipher.DecryptWithVersion(method.KeyVersion, userID, method.EncryptedSecret)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	matchedStep, ok := s.validateTOTPWithStep(strings.TrimSpace(code), secret, now)
	if !ok {
		return nil, identity.ErrInvalidMFACode
	}

	plainCodes, hashes, err := s.generateRecoveryCodes()
	if err != nil {
		return nil, err
	}

	payload, _ := json.Marshal(map[string]any{
		"user_id":     userID,
		"method_type": "totp",
		"enabled_at":  now,
	})
	ev := &identity.OutboxEvent{
		ID:          uuid.NewString(),
		EventType:   events.EventUserMFAEnabled,
		AggregateID: userID,
		Payload:     payload,
		CreatedAt:   now,
	}

	if err := s.store.ActivateMFAMethodAndSetRecoveryCodes(ctx, userID, "totp", matchedStep, hashes, ev); err != nil {
		return nil, err
	}
	if currentSessionID != "" {
		_ = s.store.UpgradeSessionAMR(ctx, currentSessionID, []string{"mfa", "totp"})
	}

	// Revoke all other pre-MFA sessions so previously issued non-MFA tokens cannot persist.
	if sessions, err := s.store.ListUserSessions(ctx, userID); err == nil {
		for _, sess := range sessions {
			if sess.ID != currentSessionID && sess.RevokedAt == nil {
				_ = s.store.RevokeSession(ctx, sess.ID, "mfa_enabled_other_sessions_revoked")
				if s.revCache != nil {
					s.revCache.MarkSessionRevoked(ctx, sess.ID, s.sessionTTL)
				}
			}
		}
	}

	return plainCodes, nil
}

// VerifyCode validates either a TOTP code (with replay protection per 30s step) or a single-use recovery code.
func (s *Service) VerifyCode(ctx context.Context, userID, code string) error {
	clean := normalizeCode(code)
	if clean == "" {
		return identity.ErrInvalidMFACode
	}

	method, err := s.store.GetMFAMethod(ctx, userID, "totp")
	if err != nil || method.Status != "active" {
		return identity.ErrInvalidMFACode
	}

	if len(clean) == 6 && isDigits(clean) {
		secret, err := s.cipher.DecryptWithVersion(method.KeyVersion, userID, method.EncryptedSecret)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if matchedStep, ok := s.validateTOTPWithStep(clean, secret, now); ok {
			updated, err := s.store.UpdateMFALastUsedStep(ctx, userID, "totp", matchedStep)
			if err != nil {
				return err
			}
			if !updated {
				return identity.ErrInvalidMFACode
			}
			return nil
		}
		return identity.ErrInvalidMFACode
	}

	hash := s.tokenHasher.HashRecoveryCode(clean)
	consumed, err := s.store.ConsumeRecoveryCode(ctx, userID, hash)
	if err != nil {
		return err
	}
	if !consumed {
		return identity.ErrInvalidMFACode
	}
	_ = s.store.InsertOutboxEvent(ctx, events.NewEvent(events.EventUserMFARecoveryCodeUsed, userID, map[string]any{
		"user_id": userID,
		"used_at": time.Now().UTC(),
	}))
	return nil
}

func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID, currentTOTP string) ([]string, error) {
	if err := s.VerifyCode(ctx, userID, currentTOTP); err != nil {
		return nil, err
	}
	plainCodes, hashes, err := s.generateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return plainCodes, nil
}

func (s *Service) DisableTOTP(ctx context.Context, userID, code string) error {
	if err := s.VerifyCode(ctx, userID, code); err != nil {
		return err
	}
	return s.store.DisableMFAMethod(ctx, userID, "totp")
}

// AdminResetMFA resets MFA for a locked-out user and revokes all active sessions.
func (s *Service) AdminResetMFA(ctx context.Context, userID, actor string) error {
	if _, err := s.store.GetUserByID(ctx, userID); err != nil {
		return err
	}
	if err := s.store.DisableMFAMethod(ctx, userID, "totp"); err != nil {
		return err
	}
	if err := s.store.RevokeUserSessions(ctx, userID, "admin_mfa_reset:"+actor); err != nil {
		return err
	}
	if s.revCache != nil {
		ttl := s.accessTokenTTL
		if ttl <= 0 {
			ttl = time.Hour
		}
		s.revCache.SetUserRevokedAfter(ctx, userID, time.Now().UTC(), ttl)
	}
	return nil
}

func (s *Service) generateRecoveryCodes() (plain []string, hashes []string, err error) {
	plain = make([]string, 0, s.codeCount)
	hashes = make([]string, 0, s.codeCount)
	for i := 0; i < s.codeCount; i++ {
		code, err := randomRecoveryCode()
		if err != nil {
			return nil, nil, err
		}
		plain = append(plain, code)
		hashes = append(hashes, s.tokenHasher.HashRecoveryCode(normalizeCode(code)))
	}
	return plain, hashes, nil
}

func randomRecoveryCode() (string, error) {
	chars := make([]byte, 12)
	max := big.NewInt(int64(len(recoveryAlphabet)))
	for i := range chars {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		chars[i] = recoveryAlphabet[n.Int64()]
	}
	return string(chars[0:4]) + "-" + string(chars[4:8]) + "-" + string(chars[8:12]), nil
}

func normalizeCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	return strings.ReplaceAll(s, "-", "")
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (s *Service) validateTOTPWithStep(code, secret string, now time.Time) (int64, bool) {
	periodSec := int64(s.totpPeriod.Seconds())
	if periodSec <= 0 {
		periodSec = 30
	}
	backSteps := int64(s.totpValidityWindow / s.totpPeriod)
	if backSteps < 1 {
		backSteps = 1
	}
	baseStep := now.Unix() / periodSec
	// Check newest first (+1 clock skew down to -backSteps, e.g., 5 minutes back) so
	// users have time to retrieve/enter OTPs while enforcing monotonic replay prevention via last_used_step.
	for offset := int64(1); offset >= -backSteps; offset-- {
		t := time.Unix((baseStep+offset)*periodSec, 0).UTC()
		ok, err := totp.ValidateCustom(code, secret, t, totp.ValidateOpts{
			Period:    uint(periodSec),
			Skew:      0,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err == nil && ok {
			return baseStep + offset, true
		}
	}
	return 0, false
}
