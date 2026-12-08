package authentication

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/mfa"
	"github.com/org/identity-service/internal/sessions"
	"github.com/org/identity-service/internal/social"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/observability"
)

type LoginInput struct {
	ClientID     string
	ClientSecret string
	AuthMethod   string
	Email        string
	Password     string
	Scopes       []string
	DPoPJKT      string
	IPAddress    string
	UserAgent    string
	DeviceLabel  string
}

type LoginResult struct {
	MFARequired       bool              `json:"mfa_required"`
	MFAChallengeToken string            `json:"mfa_challenge_token,omitempty"`
	MFAMethods        []string          `json:"mfa_methods,omitempty"`
	ExpiresIn         int64             `json:"expires_in,omitempty"`
	Tokens            *tokens.TokenPair `json:"tokens,omitempty"`
	User              *identity.User    `json:"user,omitempty"`
	RedirectURI       string            `json:"redirect_uri,omitempty"`
	RedirectTo        string            `json:"-"`
}

type RateLimitPolicy struct {
	PairMaxAttempts    int
	AccountMaxAttempts int
	IPMaxAttempts      int
	Window             time.Duration
	LockoutDuration    time.Duration
}

type Phase2Policy struct {
	MFAChallengeTTL         time.Duration
	MFAChallengeMaxAttempts int
	SocialStateTTL          time.Duration
}

type Service struct {
	store          identity.Store
	clients        *clients.Service
	sessions       *sessions.Service
	tokens         *tokens.Service
	mfaSvc         *mfa.Service
	socialReg      *social.Registry
	passwordHasher *cryptography.PasswordHasher
	tokenHasher    *cryptography.TokenHasher
	envelopeCipher *cryptography.EnvelopeCipher
	rateLimiter    cache.RateLimiter
	lockoutStore   cache.LockoutStore
	challengeCache cache.ChallengeCache
	policy         RateLimitPolicy
	p2Policy       Phase2Policy
	metrics        *observability.SecurityMetrics
	dummyHash      string
}

// SetSecurityMetrics attaches security counter recording to the authentication service.
func (s *Service) SetSecurityMetrics(m *observability.SecurityMetrics) {
	s.metrics = m
}

func NewService(
	store identity.Store,
	clientSvc *clients.Service,
	sessionSvc *sessions.Service,
	tokenSvc *tokens.Service,
	mfaSvc *mfa.Service,
	socialReg *social.Registry,
	passwordHasher *cryptography.PasswordHasher,
	tokenHasher *cryptography.TokenHasher,
	envelopeCipher *cryptography.EnvelopeCipher,
	rateLimiter cache.RateLimiter,
	lockoutStore cache.LockoutStore,
	challengeCache cache.ChallengeCache,
	policy RateLimitPolicy,
	p2Policy Phase2Policy,
) (*Service, error) {
	dummyHash, err := passwordHasher.Hash("dummy-constant-time-password-placeholder")
	if err != nil {
		return nil, fmt.Errorf("initialize dummy password hash: %w", err)
	}
	if p2Policy.MFAChallengeTTL <= 0 {
		p2Policy.MFAChallengeTTL = 5 * time.Minute
	}
	if p2Policy.MFAChallengeMaxAttempts <= 0 {
		p2Policy.MFAChallengeMaxAttempts = 5
	}
	if p2Policy.SocialStateTTL <= 0 {
		p2Policy.SocialStateTTL = 10 * time.Minute
	}
	return &Service{
		store:          store,
		clients:        clientSvc,
		sessions:       sessionSvc,
		tokens:         tokenSvc,
		mfaSvc:         mfaSvc,
		socialReg:      socialReg,
		passwordHasher: passwordHasher,
		tokenHasher:    tokenHasher,
		envelopeCipher: envelopeCipher,
		rateLimiter:    rateLimiter,
		lockoutStore:   lockoutStore,
		challengeCache: challengeCache,
		policy:         policy,
		p2Policy:       p2Policy,
		dummyHash:      dummyHash,
	}, nil
}

func (s *Service) LoginWithPassword(ctx context.Context, in LoginInput) (LoginResult, error) {
	normEmail := identity.NormalizeEmail(in.Email)

	client, err := s.clients.AuthenticateClient(ctx, in.ClientID, in.ClientSecret, in.AuthMethod)
	if err != nil {
		s.recordAttempt(ctx, "", normEmail, in.ClientID, in.IPAddress, in.UserAgent, false, "client_auth_failed")
		return LoginResult{}, err
	}

	scopes, err := clients.ValidateGrantAndScopes(client, "password", in.Scopes)
	if err != nil {
		s.recordAttempt(ctx, "", normEmail, in.ClientID, in.IPAddress, in.UserAgent, false, "grant_or_scope_denied")
		return LoginResult{}, err
	}
	if client.RequireDPoP && in.DPoPJKT == "" {
		s.recordAttempt(ctx, "", normEmail, in.ClientID, in.IPAddress, in.UserAgent, false, "dpop_required")
		return LoginResult{}, identity.ErrDPoPRequired
	}

	user, err := s.verifyPasswordCredentials(ctx, in.ClientID, normEmail, in.Password, in.IPAddress, in.UserAgent)
	if err != nil {
		return LoginResult{}, err
	}

	return s.completeOrChallengeMFA(ctx, user, client, scopes, "pwd", in.IPAddress, in.UserAgent, in.DeviceLabel, "", in.DPoPJKT)
}

func (s *Service) verifyPasswordCredentials(ctx context.Context, clientID, normEmail, password, ipAddress, userAgent string) (identity.User, error) {
	if s.rateLimiter != nil && s.policy.IPMaxAttempts > 0 && ipAddress != "" {
		allowed, _, err := s.rateLimiter.Allow(ctx, "login:ip:"+ipAddress, s.policy.IPMaxAttempts, s.policy.Window)
		if err == nil && !allowed {
			return identity.User{}, identity.ErrRateLimited
		}
	}
	if s.rateLimiter != nil && s.policy.PairMaxAttempts > 0 {
		allowed, _, err := s.rateLimiter.Allow(ctx, "login:pair:"+normEmail+":"+ipAddress, s.policy.PairMaxAttempts, s.policy.Window)
		if err == nil && !allowed {
			return identity.User{}, identity.ErrRateLimited
		}
	}
	if s.lockoutStore != nil && normEmail != "" {
		if locked, _, err := s.lockoutStore.IsLockedOut(ctx, normEmail); err == nil && locked {
			return identity.User{}, identity.ErrRateLimited
		}
	}

	user, err := s.store.GetUserByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			_, _ = s.passwordHasher.VerifyContext(ctx, password, s.dummyHash)
			s.recordAttempt(ctx, "", normEmail, clientID, ipAddress, userAgent, false, "invalid_credentials")
			s.recordAccountFailure(ctx, normEmail)
			return identity.User{}, identity.ErrInvalidCredentials
		}
		return identity.User{}, err
	}

	if user.PasswordHash == "" {
		_, _ = s.passwordHasher.VerifyContext(ctx, password, s.dummyHash)
		s.recordAttempt(ctx, user.ID, normEmail, clientID, ipAddress, userAgent, false, "no_password_set")
		s.recordAccountFailure(ctx, normEmail)
		return identity.User{}, identity.ErrInvalidCredentials
	}

	ok, err := s.passwordHasher.VerifyContext(ctx, password, user.PasswordHash)
	if err != nil {
		return identity.User{}, err
	}
	if !ok {
		s.recordAttempt(ctx, user.ID, normEmail, clientID, ipAddress, userAgent, false, "invalid_credentials")
		s.recordAccountFailure(ctx, normEmail)
		return identity.User{}, identity.ErrInvalidCredentials
	}

	if user.Status != identity.UserStatusActive {
		s.recordAttempt(ctx, user.ID, normEmail, clientID, ipAddress, userAgent, false, "user_not_active")
		s.recordAccountFailure(ctx, normEmail)
		return identity.User{}, identity.ErrInvalidCredentials
	}

	if s.rateLimiter != nil {
		_ = s.rateLimiter.Reset(ctx, "login:pair:"+normEmail+":"+ipAddress)
	}
	if s.lockoutStore != nil {
		_ = s.lockoutStore.ClearLockout(ctx, normEmail)
	}
	return user, nil
}

func (s *Service) completeOrChallengeMFA(
	ctx context.Context,
	user identity.User,
	client identity.OAuthClient,
	scopes []string,
	authMethodTag string,
	ipAddress, userAgent, deviceLabel, redirectURI, dpopJKT string,
) (LoginResult, error) {
	if authMethodTag == "" {
		authMethodTag = "pwd"
	}
	mfaEnabled := false
	if s.mfaSvc != nil {
		var err error
		mfaEnabled, err = s.mfaSvc.IsEnabled(ctx, user.ID)
		if err != nil {
			return LoginResult{}, err
		}
	}

	if client.RequireVerifiedEmail && !user.EmailVerified {
		s.metrics.RecordAuthLogin("email_not_verified")
		return LoginResult{}, identity.ErrEmailNotVerified
	}
	if client.RequireMFA && !mfaEnabled {
		return LoginResult{}, identity.ErrMFAEnrollmentRequired
	}

	if mfaEnabled {
		rawChallenge, err := cryptography.GenerateOpaqueToken(32)
		if err != nil {
			return LoginResult{}, err
		}
		now := time.Now().UTC()
		exp := now.Add(s.p2Policy.MFAChallengeTTL)
		ch := identity.AuthChallenge{
			ID:            uuid.NewString(),
			ChallengeType: identity.ChallengeMFA,
			TokenHash:     s.tokenHasher.HashChallengeToken(rawChallenge),
			UserID:        &user.ID,
			ClientUUID:    &client.ID,
			Provider:      authMethodTag,
			RedirectURI:   redirectURI,
			Scopes:        scopes,
			IPAddress:     ipAddress,
			UserAgent:     userAgent,
			MaxAttempts:   s.p2Policy.MFAChallengeMaxAttempts,
			ExpiresAt:     exp,
			CreatedAt:     now,
		}
		if err := s.saveEphemeralChallenge(ctx, ch, s.p2Policy.MFAChallengeTTL); err != nil {
			return LoginResult{}, err
		}
		s.metrics.RecordAuthLogin("mfa_required")
		return LoginResult{
			MFARequired:       true,
			MFAChallengeToken: rawChallenge,
			MFAMethods:        []string{"totp", "recovery_code"},
			ExpiresIn:         int64(s.p2Policy.MFAChallengeTTL.Seconds()),
			RedirectURI:       redirectURI,
		}, nil
	}

	return s.finalizeSession(ctx, user, client, scopes, []string{authMethodTag}, ipAddress, userAgent, deviceLabel, redirectURI, "", dpopJKT)
}

func (s *Service) VerifyMFAChallenge(
	ctx context.Context,
	client identity.OAuthClient,
	rawChallengeToken string,
	code string,
	ipAddress, userAgent, deviceLabel string,
) (LoginResult, error) {
	return s.VerifyMFAChallengeWithDPoP(ctx, client, rawChallengeToken, code, "", ipAddress, userAgent, deviceLabel)
}

func (s *Service) VerifyMFAChallengeWithDPoP(
	ctx context.Context,
	client identity.OAuthClient,
	rawChallengeToken string,
	code string,
	dpopJKT string,
	ipAddress, userAgent, deviceLabel string,
) (LoginResult, error) {
	if client.RequireDPoP && dpopJKT == "" {
		return LoginResult{}, identity.ErrDPoPRequired
	}
	if s.rateLimiter != nil && ipAddress != "" {
		if ok, _, err := s.rateLimiter.Allow(ctx, "mfa:ip:"+ipAddress, 15, 15*time.Minute); err == nil && !ok {
			return LoginResult{}, identity.ErrRateLimited
		}
	}

	if rawChallengeToken == "" || s.mfaSvc == nil {
		return LoginResult{}, identity.ErrChallengeInvalid
	}

	hash := s.tokenHasher.HashChallengeToken(rawChallengeToken)
	ch, fromCache, err := s.loadEphemeralChallenge(ctx, identity.ChallengeMFA, hash)
	if err != nil {
		return LoginResult{}, identity.ErrChallengeInvalid
	}

	now := time.Now().UTC()
	if ch.ConsumedAt != nil || !ch.ExpiresAt.After(now) || ch.UserID == nil || ch.ClientUUID == nil {
		return LoginResult{}, identity.ErrChallengeInvalid
	}
	if *ch.ClientUUID != client.ID {
		return LoginResult{}, identity.ErrUnauthorizedClient
	}
	if ch.Attempts >= ch.MaxAttempts {
		return LoginResult{}, identity.ErrChallengeInvalid
	}

	if err := s.mfaSvc.VerifyCode(ctx, *ch.UserID, code); err != nil {
		if fromCache && s.challengeCache != nil {
			_, _, _ = s.challengeCache.IncrementChallengeAttempts(ctx, identity.ChallengeMFA, hash, ch.MaxAttempts, time.Until(ch.ExpiresAt))
		} else {
			attempts, _ := s.store.IncrementChallengeAttempts(ctx, ch.ID)
			if attempts >= ch.MaxAttempts {
				_ = s.store.ConsumeChallenge(ctx, ch.ID)
			}
		}
		s.recordAttempt(ctx, *ch.UserID, "", client.ClientID, ipAddress, userAgent, false, "mfa_failed")
		return LoginResult{}, identity.ErrInvalidMFACode
	}

	if fromCache && s.challengeCache != nil {
		if _, ok, err := s.challengeCache.ConsumeChallenge(ctx, identity.ChallengeMFA, hash); err != nil || !ok {
			return LoginResult{}, identity.ErrChallengeInvalid
		}
	} else if err := s.store.ConsumeChallenge(ctx, ch.ID); err != nil {
		return LoginResult{}, identity.ErrChallengeInvalid
	}

	user, err := s.store.GetUserByID(ctx, *ch.UserID)
	if err != nil || user.Status != identity.UserStatusActive {
		return LoginResult{}, identity.ErrInvalidCredentials
	}

	baseMethod := ch.Provider
	if baseMethod == "" {
		baseMethod = "pwd"
	}
	return s.finalizeSession(ctx, user, client, ch.Scopes, []string{baseMethod, "mfa"}, ipAddress, userAgent, deviceLabel, ch.RedirectURI, "", dpopJKT)
}

func (s *Service) InitiateSocialLogin(
	ctx context.Context,
	providerName string,
	clientID string,
	redirectURI string,
	responseMode string,
	scopes []string,
	ipAddress, userAgent string,
) (authURL string, state string, err error) {
	if s.rateLimiter != nil && ipAddress != "" {
		if ok, _, err := s.rateLimiter.Allow(ctx, "social_start:ip:"+ipAddress, 30, 15*time.Minute); err == nil && !ok {
			return "", "", identity.ErrRateLimited
		}
	}
	if s.socialReg == nil {
		return "", "", identity.ErrProviderNotFound
	}
	normProv := strings.ToLower(strings.TrimSpace(providerName))
	provider, err := s.socialReg.Get(normProv)
	if err != nil {
		return "", "", err
	}

	mode := strings.ToLower(strings.TrimSpace(responseMode))
	if mode == "" {
		mode = "json"
	}
	if mode != "json" && mode != "redirect" {
		return "", "", fmt.Errorf("%w: unsupported response_mode %q (must be json or redirect)", identity.ErrValidation, responseMode)
	}
	if mode == "redirect" && redirectURI == "" {
		return "", "", fmt.Errorf("%w: redirect_uri is required when response_mode=redirect", identity.ErrValidation)
	}

	client, err := s.clients.GetClient(ctx, clientID)
	if err != nil || client.Status != "active" {
		return "", "", identity.ErrUnauthorizedClient
	}
	if redirectURI != "" {
		allowed := false
		for _, u := range client.RedirectURIs {
			if u == redirectURI {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", "", identity.ErrInvalidRedirectURI
		}
	}
	if len(scopes) == 0 {
		scopes = append([]string(nil), client.AllowedScopes...)
	}

	state, nonce, _, encVerifier, codeChallenge, err := s.createPKCEAndState(normProv)
	if err != nil {
		return "", "", err
	}

	now := time.Now().UTC()
	ch := identity.AuthChallenge{
		ID:              uuid.NewString(),
		ChallengeType:   identity.ChallengeSocialState,
		TokenHash:       s.tokenHasher.HashChallengeToken(state),
		ClientUUID:      &client.ID,
		Provider:        normProv,
		Nonce:           nonce,
		CodeVerifierEnc: encVerifier,
		RedirectURI:     redirectURI,
		ResponseMode:    mode,
		Scopes:          scopes,
		IPAddress:       ipAddress,
		UserAgent:       userAgent,
		MaxAttempts:     1,
		ExpiresAt:       now.Add(s.p2Policy.SocialStateTTL),
		CreatedAt:       now,
	}
	if err := s.saveEphemeralChallenge(ctx, ch, s.p2Policy.SocialStateTTL); err != nil {
		return "", "", err
	}

	if pkceProv, ok := provider.(social.PKCEIdentityProvider); ok {
		return pkceProv.GetAuthorizationURLWithPKCE(state, nonce, codeChallenge), state, nil
	}
	return provider.GetAuthorizationURL(state, nonce), state, nil
}

func (s *Service) CompleteSocialLogin(
	ctx context.Context,
	providerName string,
	state string,
	code string,
	ipAddress, userAgent, deviceLabel string,
) (LoginResult, error) {
	if s.rateLimiter != nil && ipAddress != "" {
		if ok, _, err := s.rateLimiter.Allow(ctx, "social_cb:ip:"+ipAddress, 30, 15*time.Minute); err == nil && !ok {
			return LoginResult{}, identity.ErrRateLimited
		}
	}
	if s.socialReg == nil {
		return LoginResult{}, identity.ErrProviderNotFound
	}
	normProv := strings.ToLower(strings.TrimSpace(providerName))
	provider, err := s.socialReg.Get(normProv)
	if err != nil {
		return LoginResult{}, err
	}
	if state == "" || code == "" {
		return LoginResult{}, identity.ErrChallengeInvalid
	}

	ch, err := s.consumeSocialState(ctx, normProv, state)
	if err != nil || ch.ClientUUID == nil || ch.UserID != nil {
		return LoginResult{}, identity.ErrChallengeInvalid
	}

	client, err := s.store.GetClientByUUID(ctx, *ch.ClientUUID)
	if err != nil || client.Status != "active" {
		return LoginResult{}, identity.ErrUnauthorizedClient
	}

	extUser, err := s.exchangeAndFetchSocialUser(ctx, provider, normProv, code, ch.Nonce, ch.CodeVerifierEnc)
	if err != nil {
		return LoginResult{}, err
	}
	if !extUser.EmailVerified {
		return LoginResult{}, fmt.Errorf("%w: external account email is not verified", identity.ErrValidation)
	}

	var user identity.User
	extIdent, err := s.store.GetExternalIdentity(ctx, normProv, extUser.Subject)
	if err == nil {
		user, err = s.store.GetUserByID(ctx, extIdent.UserID)
		if err != nil || user.Status != identity.UserStatusActive {
			return LoginResult{}, identity.ErrInvalidCredentials
		}
	} else if errors.Is(err, identity.ErrNotFound) {
		normEmail := identity.NormalizeEmail(extUser.Email)
		if normEmail == "" {
			return LoginResult{}, fmt.Errorf("%w: external provider did not return an email", identity.ErrValidation)
		}
		if _, existingErr := s.store.GetUserByEmail(ctx, normEmail); existingErr == nil {
			return LoginResult{}, identity.ErrAccountLinkRequired
		} else if !errors.Is(existingErr, identity.ErrNotFound) {
			return LoginResult{}, existingErr
		}

		displayName := extUser.DisplayName
		if displayName == "" {
			displayName = strings.TrimSpace(extUser.GivenName + " " + extUser.FamilyName)
		}
		if displayName == "" {
			displayName = strings.Split(normEmail, "@")[0]
		}
		newID := uuid.NewString()
		ev := events.NewEvent(events.EventUserRegistered, newID, map[string]any{
			"user_id":  newID,
			"email":    extUser.Email,
			"provider": normProv,
		})
		user, err = s.store.CreateSocialUser(ctx, identity.User{
			ID:            newID,
			Status:        identity.UserStatusActive,
			Email:         extUser.Email,
			EmailVerified: extUser.EmailVerified,
			DisplayName:   displayName,
			GivenName:     extUser.GivenName,
			FamilyName:    extUser.FamilyName,
		}, identity.ExternalIdentity{
			Provider:        normProv,
			ProviderSubject: extUser.Subject,
			Email:           extUser.Email,
			EmailVerified:   extUser.EmailVerified,
		}, &ev)
		if err != nil {
			return LoginResult{}, err
		}
	} else {
		return LoginResult{}, err
	}

	if ch.ResponseMode == "redirect" && ch.RedirectURI != "" {
		rawCode, err := cryptography.GenerateOpaqueToken(32)
		if err != nil {
			return LoginResult{}, err
		}
		now := time.Now().UTC()
		codeTTL := 60 * time.Second
		codeCh := identity.AuthChallenge{
			ID:            uuid.NewString(),
			ChallengeType: identity.ChallengeSocialCode,
			TokenHash:     s.tokenHasher.HashChallengeToken(rawCode),
			UserID:        &user.ID,
			ClientUUID:    ch.ClientUUID,
			Provider:      normProv,
			RedirectURI:   ch.RedirectURI,
			Scopes:        ch.Scopes,
			IPAddress:     ipAddress,
			UserAgent:     userAgent,
			MaxAttempts:   1,
			ExpiresAt:     now.Add(codeTTL),
			CreatedAt:     now,
		}
		if err := s.saveEphemeralChallenge(ctx, codeCh, codeTTL); err != nil {
			return LoginResult{}, err
		}
		parsedRedirect, err := url.Parse(ch.RedirectURI)
		if err != nil {
			return LoginResult{}, identity.ErrInvalidRedirectURI
		}
		q := parsedRedirect.Query()
		q.Set("code", rawCode)
		parsedRedirect.RawQuery = q.Encode()
		return LoginResult{
			RedirectURI: ch.RedirectURI,
			RedirectTo:  parsedRedirect.String(),
		}, nil
	}

	return s.completeOrChallengeMFA(ctx, user, client, ch.Scopes, "social", ipAddress, userAgent, deviceLabel, ch.RedirectURI, "")
}

// ExchangeSocialCode exchanges a short-lived single-use social handoff code issued by response_mode=redirect
// for session tokens (or an MFA challenge).
func (s *Service) ExchangeSocialCode(
	ctx context.Context,
	client identity.OAuthClient,
	rawCode string,
	redirectURI string,
	ipAddress, userAgent, deviceLabel string,
) (LoginResult, error) {
	if rawCode == "" {
		return LoginResult{}, identity.ErrChallengeInvalid
	}
	ch, err := s.consumeTypedChallenge(ctx, identity.ChallengeSocialCode, rawCode)
	if err != nil || ch.UserID == nil || ch.ClientUUID == nil {
		return LoginResult{}, identity.ErrChallengeInvalid
	}
	if *ch.ClientUUID != client.ID {
		return LoginResult{}, identity.ErrUnauthorizedClient
	}
	if ch.RedirectURI != "" && redirectURI != "" && ch.RedirectURI != redirectURI {
		return LoginResult{}, identity.ErrInvalidRedirectURI
	}
	user, err := s.store.GetUserByID(ctx, *ch.UserID)
	if err != nil || user.Status != identity.UserStatusActive {
		return LoginResult{}, identity.ErrInvalidCredentials
	}
	return s.completeOrChallengeMFA(ctx, user, client, ch.Scopes, "social", ipAddress, userAgent, deviceLabel, ch.RedirectURI, "")
}

// StepUpReauthenticate verifies fresh TOTP/recovery code (or password if verifying password) for the active user session,
// upgrades session AMR & auth_time, and mints a fresh step-up access+refresh token pair.
func (s *Service) StepUpReauthenticate(
	ctx context.Context,
	claims jwt.AccessTokenClaims,
	mfaCode string,
	dpopJKT string,
) (tokens.TokenPair, error) {
	if claims.TokenUse == "m2m" || claims.TokenUse == "pat" || claims.SessionID == "" {
		return tokens.TokenPair{}, identity.ErrUnauthorizedClient
	}
	if s.mfaSvc == nil || strings.TrimSpace(mfaCode) == "" {
		return tokens.TokenPair{}, identity.ErrInvalidMFACode
	}
	if err := s.mfaSvc.VerifyCode(ctx, claims.Subject, mfaCode); err != nil {
		return tokens.TokenPair{}, err
	}
	if err := s.store.UpgradeSessionAMR(ctx, claims.SessionID, []string{"mfa"}); err != nil {
		return tokens.TokenPair{}, err
	}
	sess, err := s.store.GetSession(ctx, claims.SessionID)
	if err != nil {
		return tokens.TokenPair{}, err
	}
	user, err := s.store.GetUserByID(ctx, claims.Subject)
	if err != nil || user.Status != identity.UserStatusActive {
		return tokens.TokenPair{}, identity.ErrInvalidCredentials
	}
	client, err := s.clients.GetClient(ctx, claims.ClientID)
	if err != nil || client.Status != "active" {
		return tokens.TokenPair{}, identity.ErrUnauthorizedClient
	}
	if claims.Confirmation != nil && claims.Confirmation.JKT != "" && dpopJKT != claims.Confirmation.JKT {
		return tokens.TokenPair{}, identity.ErrInvalidDPoP
	}
	effectiveJKT := dpopJKT
	if effectiveJKT == "" && claims.Confirmation != nil {
		effectiveJKT = claims.Confirmation.JKT
	}
	return s.tokens.IssueSessionTokensWithOptions(ctx, user, client, sess, strings.Fields(claims.Scope), "", effectiveJKT)
}

const freshStepUpMaxAge = 5 * time.Minute

func (s *Service) verifyFreshStepUp(ctx context.Context, claims jwt.AccessTokenClaims, currentPassword, mfaCode string) error {
	isFresh := time.Since(time.Unix(claims.IssuedAt, 0).UTC()) <= freshStepUpMaxAge
	hasMFAAMR := false
	for _, a := range claims.AMR {
		if a == "mfa" {
			hasMFAAMR = true
			break
		}
	}

	mfaEnabled := false
	if s.mfaSvc != nil {
		var err error
		mfaEnabled, err = s.mfaSvc.IsEnabled(ctx, claims.Subject)
		if err != nil {
			return err
		}
	}

	if mfaEnabled {
		if mfaCode != "" {
			if err := s.mfaSvc.VerifyCode(ctx, claims.Subject, mfaCode); err == nil {
				return nil
			}
			return identity.ErrStepUpRequired
		}
		if isFresh && hasMFAAMR {
			return nil
		}
		return identity.ErrStepUpRequired
	}

	if currentPassword != "" {
		user, err := s.store.GetUserByID(ctx, claims.Subject)
		if err == nil && user.PasswordHash != "" {
			if ok, _ := s.passwordHasher.VerifyContext(ctx, currentPassword, user.PasswordHash); ok {
				return nil
			}
		}
		return identity.ErrStepUpRequired
	}
	if isFresh {
		return nil
	}
	return identity.ErrStepUpRequired
}

// InitiateSocialLink creates a user-bound CSRF state + nonce + PKCE challenge for linking an external identity.
func (s *Service) InitiateSocialLink(ctx context.Context, claims jwt.AccessTokenClaims, providerName, currentPassword, mfaCode, ipAddress, userAgent string) (authURL string, state string, err error) {
	if err := s.verifyFreshStepUp(ctx, claims, currentPassword, mfaCode); err != nil {
		return "", "", err
	}
	userID := claims.Subject
	if s.socialReg == nil {
		return "", "", identity.ErrProviderNotFound
	}
	normProv := strings.ToLower(strings.TrimSpace(providerName))
	provider, err := s.socialReg.Get(normProv)
	if err != nil {
		return "", "", err
	}

	state, nonce, _, encVerifier, codeChallenge, err := s.createPKCEAndState(normProv + ":" + userID)
	if err != nil {
		return "", "", err
	}

	now := time.Now().UTC()
	ch := identity.AuthChallenge{
		ID:              uuid.NewString(),
		ChallengeType:   identity.ChallengeSocialState,
		TokenHash:       s.tokenHasher.HashChallengeToken(state),
		UserID:          &userID,
		Provider:        normProv,
		Nonce:           nonce,
		CodeVerifierEnc: encVerifier,
		IPAddress:       ipAddress,
		UserAgent:       userAgent,
		MaxAttempts:     1,
		ExpiresAt:       now.Add(s.p2Policy.SocialStateTTL),
		CreatedAt:       now,
	}
	if err := s.saveEphemeralChallenge(ctx, ch, s.p2Policy.SocialStateTTL); err != nil {
		return "", "", err
	}

	if pkceProv, ok := provider.(social.PKCEIdentityProvider); ok {
		return pkceProv.GetAuthorizationURLWithPKCE(state, nonce, codeChallenge), state, nil
	}
	return provider.GetAuthorizationURL(state, nonce), state, nil
}

// CompleteSocialLink validates fresh step-up auth + user-bound CSRF state + nonce + PKCE verifier before linking (provider, sub).
func (s *Service) CompleteSocialLink(ctx context.Context, claims jwt.AccessTokenClaims, providerName, state, code, currentPassword, mfaCode string) (identity.ExternalIdentity, error) {
	if err := s.verifyFreshStepUp(ctx, claims, currentPassword, mfaCode); err != nil {
		return identity.ExternalIdentity{}, err
	}
	userID := claims.Subject
	if s.socialReg == nil {
		return identity.ExternalIdentity{}, identity.ErrProviderNotFound
	}
	normProv := strings.ToLower(strings.TrimSpace(providerName))
	provider, err := s.socialReg.Get(normProv)
	if err != nil {
		return identity.ExternalIdentity{}, err
	}
	if state == "" || code == "" {
		return identity.ExternalIdentity{}, identity.ErrChallengeInvalid
	}

	ch, err := s.consumeSocialState(ctx, normProv, state)
	if err != nil || ch.UserID == nil || *ch.UserID != userID {
		return identity.ExternalIdentity{}, identity.ErrChallengeInvalid
	}

	extUser, err := s.exchangeAndFetchSocialUser(ctx, provider, normProv+":"+userID, code, ch.Nonce, ch.CodeVerifierEnc)
	if err != nil {
		return identity.ExternalIdentity{}, err
	}
	if !extUser.EmailVerified {
		return identity.ExternalIdentity{}, fmt.Errorf("%w: external account email is not verified", identity.ErrValidation)
	}

	return s.store.LinkExternalIdentity(ctx, identity.ExternalIdentity{
		UserID:          userID,
		Provider:        normProv,
		ProviderSubject: extUser.Subject,
		Email:           extUser.Email,
		EmailVerified:   extUser.EmailVerified,
	})
}

func (s *Service) UnlinkExternalIdentity(ctx context.Context, claims jwt.AccessTokenClaims, providerName, currentPassword, mfaCode string) error {
	if err := s.verifyFreshStepUp(ctx, claims, currentPassword, mfaCode); err != nil {
		return err
	}
	userID := claims.Subject
	normProv := strings.ToLower(strings.TrimSpace(providerName))
	if normProv == "" {
		return identity.ErrProviderNotFound
	}
	ev := events.NewEvent(events.EventUserIdentityUnlinked, userID, map[string]any{
		"user_id":     userID,
		"provider":    normProv,
		"unlinked_at": time.Now().UTC(),
	})
	return s.store.UnlinkExternalIdentity(ctx, userID, normProv, &ev)
}

// AuthorizeWithPKCE issues a short-lived single-use OAuth 2.1 authorization_code bound to S256 PKCE
// and redirect_uri for an authenticated interactive user session.
func (s *Service) AuthorizeWithPKCE(
	ctx context.Context,
	claims jwt.AccessTokenClaims,
	clientID string,
	redirectURI string,
	requestedScopes []string,
	codeChallenge string,
	codeChallengeMethod string,
	nonce string,
	ipAddress, userAgent string,
) (string, error) {
	if claims.TokenUse == "m2m" || claims.SessionID == "" {
		return "", identity.ErrUnauthorizedClient
	}
	if strings.ToUpper(strings.TrimSpace(codeChallengeMethod)) != "S256" || len(strings.TrimSpace(codeChallenge)) < 43 {
		return "", fmt.Errorf("%w: code_challenge_method=S256 and a valid code_challenge are required", identity.ErrValidation)
	}
	cleanNonce := strings.TrimSpace(nonce)
	if len(cleanNonce) > 256 {
		return "", fmt.Errorf("%w: nonce exceeds maximum length", identity.ErrValidation)
	}
	if redirectURI == "" {
		return "", identity.ErrInvalidRedirectURI
	}

	client, err := s.clients.GetClient(ctx, clientID)
	if err != nil {
		return "", identity.ErrUnauthorizedClient
	}
	if client.Status != "active" {
		return "", identity.ErrClientDisabled
	}

	redirectOK := false
	for _, u := range client.RedirectURIs {
		if u == redirectURI {
			redirectOK = true
			break
		}
	}
	if !redirectOK {
		return "", identity.ErrInvalidRedirectURI
	}

	scopes, err := clients.ValidateGrantAndScopes(client, "authorization_code", requestedScopes)
	if err != nil {
		return "", err
	}

	if client.RequireMFA && !jwt.HasMFA(claims.AMR) {
		return "", identity.ErrMFARequired
	}

	user, err := s.store.GetUserByID(ctx, claims.Subject)
	if err != nil || user.Status != identity.UserStatusActive {
		return "", identity.ErrInvalidCredentials
	}
	if client.RequireVerifiedEmail && !user.EmailVerified {
		return "", identity.ErrEmailNotVerified
	}

	return s.issueAuthCodeChallenge(ctx, user.ID, client.ID, redirectURI, scopes, claims.AMR, codeChallenge, cleanNonce, ipAddress, userAgent)
}

func (s *Service) issueAuthCodeChallenge(
	ctx context.Context,
	userID string,
	clientUUID string,
	redirectURI string,
	scopes []string,
	amr []string,
	codeChallenge string,
	cleanNonce string,
	ipAddress string,
	userAgent string,
) (string, error) {
	rawCode, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	codeTTL := 60 * time.Second
	amrStr := strings.Join(amr, ",")
	ch := identity.AuthChallenge{
		ID:                  uuid.NewString(),
		ChallengeType:       identity.ChallengeAuthCode,
		TokenHash:           s.tokenHasher.HashChallengeToken(rawCode),
		UserID:              &userID,
		ClientUUID:          &clientUUID,
		Provider:            amrStr,
		Nonce:               cleanNonce,
		CodeChallenge:       strings.TrimSpace(codeChallenge),
		CodeChallengeMethod: "S256",
		RedirectURI:         redirectURI,
		Scopes:              scopes,
		IPAddress:           ipAddress,
		UserAgent:           userAgent,
		MaxAttempts:         1,
		ExpiresAt:           now.Add(codeTTL),
		CreatedAt:           now,
	}
	if err := s.saveEphemeralChallenge(ctx, ch, codeTTL); err != nil {
		return "", err
	}
	return rawCode, nil
}

// ExchangeAuthorizationCode consumes a single-use OAuth 2.1 authorization_code after verifying client
// ownership, redirect_uri match, and RFC 7636 S256 PKCE code_verifier.
func (s *Service) ExchangeAuthorizationCode(
	ctx context.Context,
	client identity.OAuthClient,
	rawCode string,
	redirectURI string,
	codeVerifier string,
	ipAddress, userAgent, deviceLabel string,
) (LoginResult, error) {
	return s.ExchangeAuthorizationCodeWithDPoP(ctx, client, rawCode, redirectURI, codeVerifier, "", ipAddress, userAgent, deviceLabel)
}

func (s *Service) ExchangeAuthorizationCodeWithDPoP(
	ctx context.Context,
	client identity.OAuthClient,
	rawCode string,
	redirectURI string,
	codeVerifier string,
	dpopJKT string,
	ipAddress, userAgent, deviceLabel string,
) (LoginResult, error) {
	if _, err := clients.ValidateGrantAndScopes(client, "authorization_code", nil); err != nil {
		return LoginResult{}, err
	}
	if client.RequireDPoP && dpopJKT == "" {
		return LoginResult{}, identity.ErrDPoPRequired
	}
	if rawCode == "" || redirectURI == "" || len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		return LoginResult{}, identity.ErrChallengeInvalid
	}
	ch, err := s.consumeTypedChallenge(ctx, identity.ChallengeAuthCode, rawCode)
	if err != nil || ch.UserID == nil || ch.ClientUUID == nil {
		return LoginResult{}, identity.ErrChallengeInvalid
	}
	if *ch.ClientUUID != client.ID {
		return LoginResult{}, identity.ErrUnauthorizedClient
	}
	if ch.RedirectURI != redirectURI {
		return LoginResult{}, identity.ErrInvalidRedirectURI
	}
	if ch.CodeChallengeMethod != "S256" || social.ComputePKCEChallengeS256(codeVerifier) != ch.CodeChallenge {
		return LoginResult{}, identity.ErrInvalidCredentials
	}

	user, err := s.store.GetUserByID(ctx, *ch.UserID)
	if err != nil || user.Status != identity.UserStatusActive {
		return LoginResult{}, identity.ErrInvalidCredentials
	}

	var amr []string
	if ch.Provider != "" {
		amr = strings.Split(ch.Provider, ",")
	}
	if len(amr) == 0 {
		amr = []string{"pwd"}
	}
	return s.finalizeSession(ctx, user, client, ch.Scopes, amr, ipAddress, userAgent, deviceLabel, ch.RedirectURI, ch.Nonce, dpopJKT)
}

func (s *Service) ListExternalIdentities(ctx context.Context, userID string) ([]identity.ExternalIdentity, error) {
	return s.store.ListExternalIdentities(ctx, userID)
}

func (s *Service) createPKCEAndState(aad string) (state, nonce, codeVerifier, encVerifier, codeChallenge string, err error) {
	state, err = cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return
	}
	nonce, err = cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return
	}
	codeVerifier, err = cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return
	}
	codeChallenge = social.ComputePKCEChallengeS256(codeVerifier)
	if s.envelopeCipher != nil {
		encVerifier, err = s.envelopeCipher.Encrypt(aad, codeVerifier)
		if err != nil {
			return
		}
	} else {
		encVerifier = codeVerifier
	}
	return
}

func (s *Service) exchangeAndFetchSocialUser(ctx context.Context, provider social.IdentityProvider, aad, code, expectedNonce, encVerifier string) (*social.ExternalUser, error) {
	verifier := encVerifier
	if s.envelopeCipher != nil && encVerifier != "" {
		var err error
		verifier, err = s.envelopeCipher.Decrypt(aad, encVerifier)
		if err != nil {
			return nil, identity.ErrChallengeInvalid
		}
	}

	var (
		tokenSet *social.TokenSet
		err      error
	)
	if pkceProv, ok := provider.(social.PKCEIdentityProvider); ok && verifier != "" {
		tokenSet, err = pkceProv.ExchangeCodeWithVerifier(ctx, code, verifier)
	} else {
		tokenSet, err = provider.ExchangeCode(ctx, code)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", identity.ErrInvalidCredentials, err)
	}

	var extUser *social.ExternalUser
	if oidcProv, ok := provider.(*social.OIDCProvider); ok {
		if tokenSet.IDToken != "" {
			extUser, err = oidcProv.VerifyIDToken(ctx, tokenSet.IDToken, expectedNonce)
		} else if oidcProv.HasJWKS() {
			return nil, identity.ErrInvalidCredentials
		} else {
			extUser, err = provider.GetUserInfo(ctx, tokenSet)
		}
	} else {
		extUser, err = provider.GetUserInfo(ctx, tokenSet)
	}
	if err != nil || extUser == nil || extUser.Subject == "" {
		return nil, identity.ErrInvalidCredentials
	}
	return extUser, nil
}

func (s *Service) saveEphemeralChallenge(ctx context.Context, ch identity.AuthChallenge, ttl time.Duration) error {
	if s.challengeCache != nil {
		if err := s.challengeCache.PutChallenge(ctx, ch, ttl); err == nil {
			return nil
		}
	}
	_, err := s.store.CreateChallengeWithOutbox(ctx, ch, false, nil)
	return err
}

func (s *Service) loadEphemeralChallenge(ctx context.Context, chType identity.ChallengeType, hash string) (identity.AuthChallenge, bool, error) {
	if s.challengeCache != nil {
		if ch, ok, err := s.challengeCache.GetChallenge(ctx, chType, hash); err == nil && ok {
			return ch, true, nil
		}
	}
	ch, err := s.store.GetChallengeByHash(ctx, chType, hash)
	return ch, false, err
}

func (s *Service) consumeSocialState(ctx context.Context, normProv, rawState string) (identity.AuthChallenge, error) {
	ch, err := s.consumeTypedChallenge(ctx, identity.ChallengeSocialState, rawState)
	if err != nil || ch.Provider != normProv {
		return identity.AuthChallenge{}, identity.ErrChallengeInvalid
	}
	return ch, nil
}

func (s *Service) consumeTypedChallenge(ctx context.Context, chType identity.ChallengeType, rawToken string) (identity.AuthChallenge, error) {
	hash := s.tokenHasher.HashChallengeToken(rawToken)
	if s.challengeCache != nil {
		if ch, ok, err := s.challengeCache.ConsumeChallenge(ctx, chType, hash); err == nil && ok {
			if !ch.ExpiresAt.After(time.Now().UTC()) {
				return identity.AuthChallenge{}, identity.ErrChallengeInvalid
			}
			return ch, nil
		}
	}
	ch, err := s.store.GetChallengeByHash(ctx, chType, hash)
	if err != nil {
		return identity.AuthChallenge{}, identity.ErrChallengeInvalid
	}
	if ch.ConsumedAt != nil || !ch.ExpiresAt.After(time.Now().UTC()) {
		return identity.AuthChallenge{}, identity.ErrChallengeInvalid
	}
	if err := s.store.ConsumeChallenge(ctx, ch.ID); err != nil {
		return identity.AuthChallenge{}, identity.ErrChallengeInvalid
	}
	return ch, nil
}

func (s *Service) finalizeSession(
	ctx context.Context,
	user identity.User,
	client identity.OAuthClient,
	scopes []string,
	amr []string,
	ipAddress, userAgent, deviceLabel, redirectURI, nonce, dpopJKT string,
) (LoginResult, error) {
	sess, err := s.sessions.CreateWithAMR(ctx, user.ID, client.ID, client.ClientID, amr, ipAddress, userAgent, deviceLabel)
	if err != nil {
		return LoginResult{}, err
	}

	pair, err := s.tokens.IssueSessionTokensWithOptions(ctx, user, client, sess, scopes, nonce, dpopJKT)
	if err != nil {
		return LoginResult{}, err
	}

	s.recordAttempt(ctx, user.ID, user.Normalized, client.ClientID, ipAddress, userAgent, true, "")
	user.PasswordHash = ""
	return LoginResult{
		MFARequired: false,
		Tokens:      &pair,
		User:        &user,
		RedirectURI: redirectURI,
	}, nil
}

func (s *Service) recordAccountFailure(ctx context.Context, normEmail string) {
	if s.lockoutStore != nil && normEmail != "" && s.policy.AccountMaxAttempts > 0 {
		_, _ = s.lockoutStore.RecordFailureAndMaybeLockout(ctx, normEmail, s.policy.AccountMaxAttempts, s.policy.Window, s.policy.LockoutDuration)
	}
}

func (s *Service) Logout(ctx context.Context, sessionID, accessToken string) error {
	if accessToken != "" {
		if err := s.tokens.Revoke(ctx, accessToken, "access_token", "user_logout"); err != nil {
			return err
		}
	}
	if sessionID != "" {
		return s.sessions.RevokeSession(ctx, sessionID, "user_logout")
	}
	return nil
}

func (s *Service) LogoutAll(ctx context.Context, userID, accessToken string) error {
	if accessToken != "" {
		if err := s.tokens.Revoke(ctx, accessToken, "access_token", "user_logout_all"); err != nil {
			return err
		}
	}
	return s.sessions.RevokeAllForUser(ctx, userID, "user_logout_all")
}

func (s *Service) recordAttempt(ctx context.Context, userID, email, clientID, ip, ua string, ok bool, reason string) {
	if ok {
		s.metrics.RecordAuthLogin("success")
	} else if reason != "" {
		s.metrics.RecordAuthLogin(reason)
	} else {
		s.metrics.RecordAuthLogin("failure")
	}
	_ = s.store.RecordAuthAttempt(ctx, identity.AuthenticationAttempt{
		ID:              uuid.NewString(),
		NormalizedEmail: email,
		ClientID:        clientID,
		IPAddress:       ip,
		UserAgent:       ua,
		Succeeded:       ok,
		FailureReason:   reason,
		CreatedAt:       time.Now().UTC(),
	})

	aggID := userID
	if aggID == "" {
		aggID = email
	}
	evType := events.EventUserLoginFailed
	if ok {
		evType = events.EventUserLoginSucceeded
	}
	_ = s.store.InsertOutboxEvent(ctx, events.NewEvent(evType, aggID, map[string]any{
		"user_id":   userID,
		"email":     email,
		"client_id": clientID,
		"ip":        ip,
		"reason":    reason,
	}))
}
