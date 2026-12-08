package clients

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/cryptography"
)

const (
	clientCacheTTL = 2 * time.Minute

	AuthMethodClientSecretBasic = "client_secret_basic"
	AuthMethodClientSecretPost  = "client_secret_post"
	AuthMethodNone              = "none"
)

type RegisterClientInput struct {
	TenantID               string
	ApplicationSlug        string
	ApplicationName        string
	ClientID               string
	Name                   string
	ClientType             identity.ClientType
	AuthMethod             string
	AllowedGrantTypes      []string
	AllowedScopes          []string
	DefaultScopes          []string
	AllowedAudiences       []string
	RedirectURIs           []string
	AccessTokenTTLSeconds  int
	RefreshTokenTTLSeconds int
	RateLimitPerMin        int
	RequireMFA             bool
	RequireVerifiedEmail   bool
	RequireDPoP            bool
	AllowRefreshRotation   *bool
}

type RegisterClientResult struct {
	Client      identity.OAuthClient `json:"client"`
	PlainSecret string               `json:"client_secret,omitempty"`
}

type Service struct {
	store       identity.Store
	cache       cache.ClientCache
	revCache    cache.RevocationCache
	rateLimiter cache.RateLimiter
	hasher      *cryptography.TokenHasher
}

func NewService(store identity.Store, c cache.ClientCache, rl cache.RateLimiter, hasher *cryptography.TokenHasher) *Service {
	return &Service{
		store:       store,
		cache:       c,
		rateLimiter: rl,
		hasher:      hasher,
	}
}

// SetRevocationCache enables instant M2M token cutoff when a client is disabled.
func (s *Service) SetRevocationCache(rc cache.RevocationCache) {
	s.revCache = rc
}

func normalizeAndValidateAuthMethod(clientType identity.ClientType, authMethod string) (string, error) {
	m := strings.TrimSpace(authMethod)
	if clientType == identity.ClientTypePublic {
		if m != "" && m != AuthMethodNone {
			return "", fmt.Errorf("%w: public clients must use auth_method 'none'", identity.ErrValidation)
		}
		return AuthMethodNone, nil
	}
	if m == "" {
		return AuthMethodClientSecretBasic, nil
	}
	if m != AuthMethodClientSecretBasic && m != AuthMethodClientSecretPost {
		return "", fmt.Errorf("%w: invalid auth_method %q for confidential client (must be %q or %q)", identity.ErrValidation, m, AuthMethodClientSecretBasic, AuthMethodClientSecretPost)
	}
	return m, nil
}

func validateGrantTypes(grants []string) error {
	for _, g := range grants {
		switch g {
		case "password", "refresh_token", "client_credentials", "authorization_code":
		default:
			return fmt.Errorf("%w: unsupported grant_type %q", identity.ErrValidation, g)
		}
	}
	return nil
}

func validateRedirectURIs(uris []string) error {
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" {
			return fmt.Errorf("%w: invalid redirect_uri %q", identity.ErrValidation, raw)
		}
		host := strings.ToLower(u.Hostname())
		switch strings.ToLower(u.Scheme) {
		case "https":
		case "http":
			if host != "localhost" && host != "127.0.0.1" && host != "::1" {
				return fmt.Errorf("%w: non-HTTPS redirect_uri %q is only allowed for localhost", identity.ErrValidation, raw)
			}
		default:
			return fmt.Errorf("%w: unsupported redirect_uri scheme in %q", identity.ErrValidation, raw)
		}
	}
	return nil
}

func (s *Service) RegisterClient(ctx context.Context, in RegisterClientInput) (RegisterClientResult, error) {
	trimmedClientID := strings.TrimSpace(in.ClientID)
	if trimmedClientID == "" {
		return RegisterClientResult{}, fmt.Errorf("%w: client_id is required", identity.ErrValidation)
	}
	if in.ClientType != identity.ClientTypeConfidential && in.ClientType != identity.ClientTypePublic {
		return RegisterClientResult{}, fmt.Errorf("%w: client_type must be 'confidential' or 'public'", identity.ErrValidation)
	}

	authMethod, err := normalizeAndValidateAuthMethod(in.ClientType, in.AuthMethod)
	if err != nil {
		return RegisterClientResult{}, err
	}

	grants := in.AllowedGrantTypes
	if len(grants) == 0 {
		grants = []string{"password", "refresh_token"}
	}
	if err := validateGrantTypes(grants); err != nil {
		return RegisterClientResult{}, err
	}
	if err := validateRedirectURIs(in.RedirectURIs); err != nil {
		return RegisterClientResult{}, err
	}
	if in.AccessTokenTTLSeconds < 0 || in.RefreshTokenTTLSeconds < 0 || in.RateLimitPerMin < 0 {
		return RegisterClientResult{}, fmt.Errorf("%w: TTL and rate limit values must not be negative", identity.ErrValidation)
	}

	// Check client_id availability BEFORE creating an application row to avoid orphaned applications.
	if _, err := s.store.GetClientByClientID(ctx, trimmedClientID); err == nil {
		return RegisterClientResult{}, identity.ErrAlreadyExists
	} else if !errors.Is(err, identity.ErrNotFound) {
		return RegisterClientResult{}, err
	}

	appSlug := strings.TrimSpace(in.ApplicationSlug)
	if appSlug == "" {
		appSlug = trimmedClientID
	}
	app, err := s.store.GetApplicationBySlug(ctx, appSlug)
	if errors.Is(err, identity.ErrNotFound) {
		appName := strings.TrimSpace(in.ApplicationName)
		if appName == "" {
			appName = strings.TrimSpace(in.Name)
		}
		if appName == "" {
			appName = appSlug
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
				return RegisterClientResult{}, fmt.Errorf("%w: tenant %q", identity.ErrNotFound, tenantID)
			}
		}
		app, err = s.store.CreateApplication(ctx, identity.Application{
			ID:       uuid.NewString(),
			TenantID: tenantID,
			Slug:     appSlug,
			Name:     appName,
		})
	}
	if err != nil {
		return RegisterClientResult{}, err
	}

	scopes := in.AllowedScopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	if err := validateSubset(in.DefaultScopes, scopes); err != nil {
		return RegisterClientResult{}, err
	}
	accessTTL := in.AccessTokenTTLSeconds
	if accessTTL == 0 {
		accessTTL = 600
	}
	refreshTTL := in.RefreshTokenTTLSeconds
	if refreshTTL == 0 {
		refreshTTL = 2592000
	}
	rateLimit := in.RateLimitPerMin
	if rateLimit == 0 {
		rateLimit = 120
	}
	allowRotation := true
	if in.AllowRefreshRotation != nil {
		allowRotation = *in.AllowRefreshRotation
	}

	client := identity.OAuthClient{
		ID:                     uuid.NewString(),
		ApplicationID:          app.ID,
		ClientID:               trimmedClientID,
		Name:                   strings.TrimSpace(in.Name),
		ClientType:             in.ClientType,
		AuthMethod:             authMethod,
		AllowedGrantTypes:      grants,
		AllowedScopes:          scopes,
		DefaultScopes:          append([]string(nil), in.DefaultScopes...),
		AllowedAudiences:       in.AllowedAudiences,
		RedirectURIs:           in.RedirectURIs,
		AccessTokenTTLSeconds:  accessTTL,
		RefreshTokenTTLSeconds: refreshTTL,
		RateLimitPerMin:        rateLimit,
		Status:                 "active",
		RequireMFA:             in.RequireMFA,
		RequireVerifiedEmail:   in.RequireVerifiedEmail,
		RequireDPoP:            in.RequireDPoP,
		AllowRefreshRotation:   allowRotation,
	}

	var plainSecret string
	var initialSecret *identity.ClientSecret
	if client.ClientType == identity.ClientTypeConfidential {
		raw, err := cryptography.GenerateOpaqueToken(32)
		if err != nil {
			return RegisterClientResult{}, err
		}
		plainSecret = "iam_cs_" + raw
		initialSecret = &identity.ClientSecret{
			ID:         uuid.NewString(),
			ClientUUID: client.ID,
			SecretHash: s.hasher.HashClientSecret(plainSecret),
			KeyPrefix:  plainSecret[:14],
		}
	}

	created, err := s.store.CreateClient(ctx, client, initialSecret)
	if err != nil {
		return RegisterClientResult{}, err
	}
	if s.cache != nil {
		s.cache.SetClient(ctx, created, clientCacheTTL)
	}
	return RegisterClientResult{Client: created, PlainSecret: plainSecret}, nil
}

func (s *Service) GetClient(ctx context.Context, clientID string) (identity.OAuthClient, error) {
	if s.cache != nil {
		if c, ok := s.cache.GetClient(ctx, clientID); ok {
			return c, nil
		}
	}
	c, err := s.store.GetClientByClientID(ctx, clientID)
	if err != nil {
		return identity.OAuthClient{}, err
	}
	if s.cache != nil {
		s.cache.SetClient(ctx, c, clientCacheTTL)
	}
	return c, nil
}

// AuthenticateClient validates client existence, active status, per-client rate limit,
// strict auth_method match, and secret verification (for confidential clients).
func (s *Service) AuthenticateClient(ctx context.Context, clientID, clientSecret, presentedAuthMethod string) (identity.OAuthClient, error) {
	c, err := s.GetClient(ctx, clientID)
	if err != nil {
		return identity.OAuthClient{}, identity.ErrUnauthorizedClient
	}
	if c.Status != "active" {
		return identity.OAuthClient{}, identity.ErrClientDisabled
	}

	if s.rateLimiter != nil && c.RateLimitPerMin > 0 {
		allowed, _, rlErr := s.rateLimiter.Allow(ctx, "client_rl:"+c.ClientID, c.RateLimitPerMin, time.Minute)
		if rlErr == nil && !allowed {
			return identity.OAuthClient{}, identity.ErrRateLimited
		}
	}

	if c.ClientType == identity.ClientTypePublic {
		if presentedAuthMethod != AuthMethodNone || clientSecret != "" {
			return identity.OAuthClient{}, identity.ErrUnauthorizedClient
		}
		return c, nil
	}

	if presentedAuthMethod != c.AuthMethod {
		return identity.OAuthClient{}, fmt.Errorf("%w: expected auth_method %s", identity.ErrUnauthorizedClient, c.AuthMethod)
	}
	if clientSecret == "" {
		return identity.OAuthClient{}, identity.ErrUnauthorizedClient
	}

	secrets, err := s.store.GetActiveClientSecrets(ctx, c.ID)
	if err != nil {
		return identity.OAuthClient{}, err
	}
	for _, sec := range secrets {
		if s.hasher.VerifyClientSecret(clientSecret, sec.SecretHash) {
			return c, nil
		}
	}
	return identity.OAuthClient{}, identity.ErrUnauthorizedClient
}

func (s *Service) RotateSecret(ctx context.Context, clientID string, revokePrevious bool) (string, identity.ClientSecret, error) {
	c, err := s.store.GetClientByClientID(ctx, clientID)
	if err != nil {
		return "", identity.ClientSecret{}, err
	}
	if c.ClientType != identity.ClientTypeConfidential {
		return "", identity.ClientSecret{}, fmt.Errorf("%w: public clients do not have client secrets", identity.ErrValidation)
	}

	raw, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return "", identity.ClientSecret{}, err
	}
	plain := "iam_cs_" + raw
	sec := identity.ClientSecret{
		ID:         uuid.NewString(),
		ClientUUID: c.ID,
		SecretHash: s.hasher.HashClientSecret(plain),
		KeyPrefix:  plain[:14],
		Status:     "active",
		CreatedAt:  time.Now().UTC(),
	}
	if err := s.store.RotateClientSecret(ctx, c.ID, sec, revokePrevious); err != nil {
		return "", identity.ClientSecret{}, err
	}
	if s.cache != nil {
		s.cache.InvalidateClient(ctx, clientID)
	}
	_ = s.store.InsertOutboxEvent(ctx, events.NewEvent(events.EventClientSecretRotated, clientID, map[string]any{
		"client_id":       clientID,
		"key_prefix":      sec.KeyPrefix,
		"revoke_previous": revokePrevious,
	}))
	sec.SecretHash = ""
	return plain, sec, nil
}

func (s *Service) SetStatus(ctx context.Context, clientID, status string) error {
	if status != "active" && status != "disabled" {
		return fmt.Errorf("%w: invalid status %q", identity.ErrValidation, status)
	}
	if err := s.store.SetClientStatus(ctx, clientID, status); err != nil {
		return err
	}
	if s.cache != nil {
		s.cache.InvalidateClient(ctx, clientID)
	}
	if status == "disabled" && s.revCache != nil {
		s.revCache.SetClientRevokedAfter(ctx, clientID, time.Now().UTC(), 24*time.Hour)
	}
	return nil
}

func (s *Service) UpdateClient(ctx context.Context, client identity.OAuthClient) (identity.OAuthClient, error) {
	authMethod, err := normalizeAndValidateAuthMethod(client.ClientType, client.AuthMethod)
	if err != nil {
		return identity.OAuthClient{}, err
	}
	if err := validateGrantTypes(client.AllowedGrantTypes); err != nil {
		return identity.OAuthClient{}, err
	}
	if err := validateSubset(client.DefaultScopes, client.AllowedScopes); err != nil {
		return identity.OAuthClient{}, err
	}
	if err := validateRedirectURIs(client.RedirectURIs); err != nil {
		return identity.OAuthClient{}, err
	}
	if client.AccessTokenTTLSeconds <= 0 || client.RefreshTokenTTLSeconds <= 0 || client.RateLimitPerMin < 0 {
		return identity.OAuthClient{}, fmt.Errorf("%w: TTL values must be positive and rate limit non-negative", identity.ErrValidation)
	}
	client.AuthMethod = authMethod
	updated, err := s.store.UpdateClient(ctx, client)
	if err != nil {
		return identity.OAuthClient{}, err
	}
	if s.cache != nil {
		s.cache.InvalidateClient(ctx, client.ClientID)
	}
	return updated, nil
}

func (s *Service) ListClients(ctx context.Context) ([]identity.OAuthClient, error) {
	return s.store.ListClients(ctx)
}

func (s *Service) ListClientSecrets(ctx context.Context, clientID string) ([]identity.ClientSecret, error) {
	c, err := s.store.GetClientByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return s.store.ListClientSecrets(ctx, c.ID)
}

// ValidateGrantAndScopes ensures the client permits the grant type and every requested scope.
func ValidateGrantAndScopes(c identity.OAuthClient, grantType string, requested []string) ([]string, error) {
	grantOK := false
	for _, g := range c.AllowedGrantTypes {
		if g == grantType {
			grantOK = true
			break
		}
	}
	if !grantOK {
		return nil, identity.ErrGrantNotAllowed
	}

	if len(requested) == 0 {
		if len(c.DefaultScopes) > 0 {
			return append([]string(nil), c.DefaultScopes...), nil
		}
		return append([]string(nil), c.AllowedScopes...), nil
	}

	allowed := make(map[string]struct{}, len(c.AllowedScopes))
	for _, sc := range c.AllowedScopes {
		allowed[sc] = struct{}{}
	}
	for _, req := range requested {
		if _, ok := allowed[req]; !ok {
			return nil, fmt.Errorf("%w: %s", identity.ErrScopeNotAllowed, req)
		}
	}
	return requested, nil
}

func validateSubset(sub, superset []string) error {
	if len(sub) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(superset))
	for _, s := range superset {
		allowed[s] = struct{}{}
	}
	for _, item := range sub {
		if _, ok := allowed[item]; !ok {
			return fmt.Errorf("%w: default_scope %q must be present in allowed_scopes", identity.ErrValidation, item)
		}
	}
	return nil
}
