package pats

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/jwt"
)

const TokenPrefixLiteral = "iam_pat_"

type CreatePATResult struct {
	Token     identity.PersonalAccessToken `json:"token"`
	Plaintext string                       `json:"plaintext_token"`
}

type Service struct {
	store  identity.Store
	hasher *cryptography.TokenHasher
	maxTTL time.Duration
}

func NewService(store identity.Store, hasher *cryptography.TokenHasher, maxTTL time.Duration) *Service {
	if maxTTL <= 0 {
		maxTTL = 90 * 24 * time.Hour
	}
	return &Service{
		store:  store,
		hasher: hasher,
		maxTTL: maxTTL,
	}
}

func (s *Service) CreatePAT(ctx context.Context, userID, tenantID, name string, scopes []string, ttl time.Duration) (CreatePATResult, error) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" || len(cleanName) > 80 {
		return CreatePATResult{}, fmt.Errorf("%w: token name is required (max 80 chars)", identity.ErrValidation)
	}
	if ttl <= 0 || ttl > s.maxTTL {
		return CreatePATResult{}, fmt.Errorf("%w: expiration must be positive and within %s (never-expiring tokens are forbidden)", identity.ErrValidation, s.maxTTL)
	}
	cleanScopes, err := validatePATScopes(scopes)
	if err != nil {
		return CreatePATResult{}, err
	}

	rawRand, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return CreatePATResult{}, err
	}
	rawToken := TokenPrefixLiteral + rawRand
	prefix := rawToken[:16]

	pat := identity.PersonalAccessToken{
		ID:          uuid.NewString(),
		UserID:      userID,
		TenantID:    tenantID,
		Name:        cleanName,
		TokenPrefix: prefix,
		TokenHash:   s.hasher.HashPersonalAccessToken(rawToken),
		Scopes:      cleanScopes,
		ExpiresAt:   time.Now().UTC().Add(ttl),
	}
	created, err := s.store.CreatePersonalAccessToken(ctx, pat)
	if err != nil {
		return CreatePATResult{}, err
	}
	created.TokenHash = ""
	return CreatePATResult{Token: created, Plaintext: rawToken}, nil
}

func validatePATScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: at least one explicit scope is required", identity.ErrValidation)
	}
	seen := make(map[string]bool, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		sc := strings.TrimSpace(raw)
		if sc == "" {
			continue
		}
		lower := strings.ToLower(sc)
		if lower == "*" || lower == "org:admin" || strings.HasPrefix(lower, "iam:") {
			return nil, fmt.Errorf("%w: scope %q is forbidden on personal access tokens (no /v1/admin/* privileges)", identity.ErrValidation, sc)
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one explicit scope is required", identity.ErrValidation)
	}
	return out, nil
}

// VerifyPAT validates a raw iam_pat_ token and returns scoped AccessTokenClaims with TokenUse="pat".
func (s *Service) VerifyPAT(ctx context.Context, rawToken string) (jwt.AccessTokenClaims, error) {
	if !strings.HasPrefix(rawToken, TokenPrefixLiteral) {
		return jwt.AccessTokenClaims{}, identity.ErrTokenRevoked
	}
	hash := s.hasher.HashPersonalAccessToken(rawToken)
	pat, err := s.store.GetPersonalAccessTokenByHash(ctx, hash)
	if err != nil {
		return jwt.AccessTokenClaims{}, identity.ErrTokenRevoked
	}
	now := time.Now().UTC()
	if pat.RevokedAt != nil || !pat.ExpiresAt.After(now) {
		return jwt.AccessTokenClaims{}, identity.ErrTokenRevoked
	}
	user, err := s.store.GetUserByID(ctx, pat.UserID)
	if err != nil || user.Status != identity.UserStatusActive {
		return jwt.AccessTokenClaims{}, identity.ErrUserNotActive
	}

	authz, _ := s.store.ResolveUserAuthorization(ctx, pat.UserID, "")
	_ = s.store.TouchPersonalAccessToken(ctx, pat.ID, now)

	return jwt.AccessTokenClaims{
		Subject:           pat.UserID,
		IssuedAt:          pat.CreatedAt.Unix(),
		NotBefore:         pat.CreatedAt.Unix(),
		ExpiresAt:         pat.ExpiresAt.Unix(),
		JTI:               "pat:" + pat.ID,
		ClientID:          "pat:" + pat.ID,
		TenantID:          effectiveTenant(pat.TenantID, user.TenantID),
		TokenUse:          "pat",
		Scope:             strings.Join(pat.Scopes, " "),
		Roles:             authz.Roles,
		Permissions:       authz.Permissions,
		DeniedPermissions: authz.DeniedPermissions,
		Groups:            authz.Groups,
	}, nil
}

func (s *Service) ListUserPATs(ctx context.Context, userID string) ([]identity.PersonalAccessToken, error) {
	return s.store.ListPersonalAccessTokens(ctx, userID)
}

func (s *Service) RevokeUserPAT(ctx context.Context, userID, patID string) error {
	return s.store.RevokePersonalAccessToken(ctx, userID, patID)
}

func effectiveTenant(a, b string) string {
	if a != "" {
		return a
	}
	if b != "" {
		return b
	}
	return identity.DefaultTenantID
}
