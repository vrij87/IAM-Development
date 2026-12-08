package social

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/identity"
)

type TokenSet struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// flexBool parses both boolean true/false and string "true"/"false" (Apple OIDC compatibility).
type flexBool bool

func (b *flexBool) UnmarshalJSON(raw []byte) error {
	var bv bool
	if err := json.Unmarshal(raw, &bv); err == nil {
		*b = flexBool(bv)
		return nil
	}
	var sv string
	if err := json.Unmarshal(raw, &sv); err == nil {
		*b = flexBool(strings.EqualFold(strings.TrimSpace(sv), "true"))
		return nil
	}
	return errors.New("invalid boolean value")
}

type ExternalUser struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	DisplayName   string `json:"name"`
	GivenName     string `json:"given_name"`
	FamilyName    string `json:"family_name"`
}

// IdentityProvider abstracts external OIDC / OAuth2 identity providers (Google, Microsoft, Apple, GitHub).
type IdentityProvider interface {
	GetAuthorizationURL(state string, nonce string) string
	ExchangeCode(ctx context.Context, code string) (*TokenSet, error)
	GetUserInfo(ctx context.Context, tokens *TokenSet) (*ExternalUser, error)
}

// PKCEIdentityProvider extends IdentityProvider with RFC 7636 S256 PKCE support.
type PKCEIdentityProvider interface {
	IdentityProvider
	GetAuthorizationURLWithPKCE(state, nonce, codeChallenge string) string
	ExchangeCodeWithVerifier(ctx context.Context, code, codeVerifier string) (*TokenSet, error)
}

// ComputePKCEChallengeS256 derives an S256 code_challenge from a high-entropy code_verifier.
func ComputePKCEChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Registry maps configured provider names to IdentityProvider implementations.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]IdentityProvider
	configs   map[string]config.SocialProviderConfig
}

func NewRegistry(cfgs []config.SocialProviderConfig) *Registry {
	reg := &Registry{
		providers: make(map[string]IdentityProvider),
		configs:   make(map[string]config.SocialProviderConfig),
	}
	for _, c := range cfgs {
		name := strings.ToLower(strings.TrimSpace(c.Name))
		if name == "" {
			continue
		}
		reg.providers[name] = NewOIDCProvider(c, nil)
		reg.configs[name] = c
	}
	return reg
}

func (r *Registry) Register(name string, p IdentityProvider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	norm := strings.ToLower(strings.TrimSpace(name))
	r.providers[norm] = p
	if _, exists := r.configs[norm]; !exists {
		r.configs[norm] = config.SocialProviderConfig{Name: norm}
	}
}

func (r *Registry) Get(name string) (IdentityProvider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, identity.ErrProviderNotFound
	}
	return p, nil
}

// SyncToStore ensures every registered provider has a row in identity_providers
// so external_identities foreign-key constraints are satisfied.
func (r *Registry) SyncToStore(ctx context.Context, store identity.Store) error {
	r.mu.RLock()
	cfgs := make([]config.SocialProviderConfig, 0, len(r.configs))
	for name, c := range r.configs {
		c.Name = name
		cfgs = append(cfgs, c)
	}
	r.mu.RUnlock()

	for _, c := range cfgs {
		if err := store.UpsertIdentityProvider(ctx, identity.IdentityProviderRecord{
			Name:        c.Name,
			IssuerURL:   c.IssuerURL,
			AuthURL:     c.AuthURL,
			TokenURL:    c.TokenURL,
			UserInfoURL: c.UserInfoURL,
			JWKSURL:     c.JWKSURL,
			ClientID:    c.ClientID,
			RedirectURL: c.RedirectURL,
			Scopes:      c.Scopes,
			Status:      "active",
		}); err != nil {
			return err
		}
	}
	return nil
}

// OIDCProvider implements PKCEIdentityProvider using standard OAuth2 + OIDC endpoints.
type OIDCProvider struct {
	cfg        config.SocialProviderConfig
	httpClient *http.Client

	jwksMu      sync.RWMutex
	jwks        jose.JSONWebKeySet
	jwksUntil   time.Time
	jwksForceAt time.Time
}

// HasJWKS reports whether this provider expects cryptographic OIDC ID-token verification via JWKS.
func (p *OIDCProvider) HasJWKS() bool {
	return strings.TrimSpace(p.cfg.JWKSURL) != ""
}

func NewOIDCProvider(cfg config.SocialProviderConfig, httpClient *http.Client) *OIDCProvider {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	return &OIDCProvider{cfg: cfg, httpClient: httpClient}
}

func (p *OIDCProvider) GetAuthorizationURL(state, nonce string) string {
	return p.GetAuthorizationURLWithPKCE(state, nonce, "")
}

func (p *OIDCProvider) GetAuthorizationURLWithPKCE(state, nonce, codeChallenge string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", state)
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	sep := "?"
	if strings.Contains(p.cfg.AuthURL, "?") {
		sep = "&"
	}
	return p.cfg.AuthURL + sep + q.Encode()
}

func (p *OIDCProvider) ExchangeCode(ctx context.Context, code string) (*TokenSet, error) {
	return p.ExchangeCodeWithVerifier(ctx, code, "")
}

func (p *OIDCProvider) ExchangeCodeWithVerifier(ctx context.Context, code, codeVerifier string) (*TokenSet, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.cfg.RedirectURL)
	form.Set("client_id", p.cfg.ClientID)
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("exchange code: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("provider token endpoint returned %d", resp.StatusCode)
	}

	var ts TokenSet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ts); err != nil {
		return nil, err
	}
	return &ts, nil
}

// VerifyIDToken validates an OIDC ID Token against the provider's JWKS and verifies the expected nonce.
// If the ID token's kid is absent from the cached JWKS (e.g., upstream key rotation), it triggers one bounded JWKS refresh.
func (p *OIDCProvider) VerifyIDToken(ctx context.Context, idToken, expectedNonce string) (*ExternalUser, error) {
	if p.cfg.JWKSURL == "" {
		return nil, errors.New("provider jwks_url not configured")
	}
	jwks, err := p.fetchJWKS(ctx, false)
	if err != nil {
		return nil, err
	}

	parsed, err := josejwt.ParseSigned(idToken, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("parse id_token: %w", err)
	}
	if len(parsed.Headers) == 0 {
		return nil, errors.New("id_token missing header")
	}
	kid := parsed.Headers[0].KeyID
	matchedKey := findMatchingJWK(jwks, kid)
	if matchedKey == nil && kid != "" {
		if refreshed, rErr := p.fetchJWKS(ctx, true); rErr == nil {
			jwks = refreshed
			matchedKey = findMatchingJWK(jwks, kid)
		}
	}
	if matchedKey == nil {
		return nil, errors.New("id_token signing key not found in provider JWKS")
	}

	var claims struct {
		Issuer          string   `json:"iss"`
		Subject         string   `json:"sub"`
		Audience        any      `json:"aud"`
		AuthorizedParty string   `json:"azp"`
		ExpiresAt       int64    `json:"exp"`
		Nonce           string   `json:"nonce"`
		Email           string   `json:"email"`
		EmailVerified   flexBool `json:"email_verified"`
		Name            string   `json:"name"`
		GivenName       string   `json:"given_name"`
		FamilyName      string   `json:"family_name"`
	}
	if err := parsed.Claims(matchedKey.Key, &claims); err != nil {
		return nil, fmt.Errorf("verify id_token signature: %w", err)
	}
	if p.cfg.IssuerURL != "" && claims.Issuer != p.cfg.IssuerURL {
		return nil, errors.New("id_token issuer mismatch")
	}
	if claims.ExpiresAt <= time.Now().UTC().Unix() {
		return nil, errors.New("id_token expired")
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return nil, errors.New("id_token nonce mismatch")
	}
	if !audienceMatches(claims.Audience, claims.AuthorizedParty, p.cfg.ClientID) {
		return nil, errors.New("id_token audience mismatch")
	}
	if claims.Subject == "" {
		return nil, errors.New("id_token missing sub")
	}
	return &ExternalUser{
		Subject:       claims.Subject,
		Email:         claims.Email,
		EmailVerified: bool(claims.EmailVerified),
		DisplayName:   claims.Name,
		GivenName:     claims.GivenName,
		FamilyName:    claims.FamilyName,
	}, nil
}

func (p *OIDCProvider) GetUserInfo(ctx context.Context, tokens *TokenSet) (*ExternalUser, error) {
	if tokens == nil || tokens.AccessToken == "" {
		return nil, errors.New("missing provider access token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.UserInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("userinfo endpoint returned %d", resp.StatusCode)
	}

	var raw struct {
		Subject       string   `json:"sub"`
		Email         string   `json:"email"`
		EmailVerified flexBool `json:"email_verified"`
		DisplayName   string   `json:"name"`
		GivenName     string   `json:"given_name"`
		FamilyName    string   `json:"family_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	if raw.Subject == "" {
		return nil, errors.New("userinfo response missing sub")
	}
	return &ExternalUser{
		Subject:       raw.Subject,
		Email:         raw.Email,
		EmailVerified: bool(raw.EmailVerified),
		DisplayName:   raw.DisplayName,
		GivenName:     raw.GivenName,
		FamilyName:    raw.FamilyName,
	}, nil
}

func findMatchingJWK(jwks jose.JSONWebKeySet, kid string) *jose.JSONWebKey {
	for i := range jwks.Keys {
		if jwks.Keys[i].KeyID == kid || (kid == "" && len(jwks.Keys) == 1) {
			return &jwks.Keys[i]
		}
	}
	return nil
}

func (p *OIDCProvider) fetchJWKS(ctx context.Context, force bool) (jose.JSONWebKeySet, error) {
	now := time.Now().UTC()
	p.jwksMu.RLock()
	if !force && now.Before(p.jwksUntil) && len(p.jwks.Keys) > 0 {
		cached := p.jwks
		p.jwksMu.RUnlock()
		return cached, nil
	}
	if force && !p.jwksForceAt.IsZero() && now.Sub(p.jwksForceAt) < 10*time.Second && len(p.jwks.Keys) > 0 {
		cached := p.jwks
		p.jwksMu.RUnlock()
		return cached, nil
	}
	p.jwksMu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.JWKSURL, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return jose.JSONWebKeySet{}, fmt.Errorf("jwks endpoint returned %d", resp.StatusCode)
	}

	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return jose.JSONWebKeySet{}, err
	}

	p.jwksMu.Lock()
	p.jwks = set
	p.jwksUntil = now.Add(5 * time.Minute)
	if force {
		p.jwksForceAt = now
	}
	p.jwksMu.Unlock()
	return set, nil
}

func audienceMatches(aud any, azp, clientID string) bool {
	if clientID == "" {
		return true
	}
	switch v := aud.(type) {
	case string:
		if v != clientID {
			return false
		}
		if azp != "" {
			return azp == clientID
		}
		return true
	case []any:
		found := false
		for _, item := range v {
			if s, ok := item.(string); ok && s == clientID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		if len(v) > 1 {
			return azp == clientID
		}
		if azp != "" {
			return azp == clientID
		}
		return true
	}
	return false
}
