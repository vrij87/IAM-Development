package tokens

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/observability"
)

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
}

type IntrospectionResult struct {
	Active             bool     `json:"active"`
	Subject            string   `json:"sub,omitempty"`
	ClientID           string   `json:"client_id,omitempty"`
	TenantID           string   `json:"tenant_id,omitempty"`
	Audience           []string `json:"aud,omitempty"`
	TokenUse           string   `json:"token_use,omitempty"`
	Scope              string   `json:"scope,omitempty"`
	Roles              []string `json:"roles,omitempty"`
	Permissions        []string `json:"permissions,omitempty"`
	DeniedPermissions  []string `json:"denied_permissions,omitempty"`
	PermissionsOmitted bool     `json:"permissions_omitted,omitempty"`
	Groups             []string `json:"groups,omitempty"`
	AMR                []string `json:"amr,omitempty"`
	SessionID          string   `json:"sid,omitempty"`
	JTI                string   `json:"jti,omitempty"`
	ExpiresAt          int64    `json:"exp,omitempty"`
	IssuedAt           int64    `json:"iat,omitempty"`
	Issuer             string   `json:"iss,omitempty"`
}

type Service struct {
	store         identity.Store
	revCache      cache.RevocationCache
	jwtService    *jwt.TokenService
	tokenHasher   *cryptography.TokenHasher
	metrics       *observability.SecurityMetrics
	defaultAccTTL time.Duration
	defaultRefTTL time.Duration
}

// SetSecurityMetrics attaches security counter recording to the token service.
func (s *Service) SetSecurityMetrics(m *observability.SecurityMetrics) {
	s.metrics = m
}

// Issuer returns the canonical token issuer URI.
func (s *Service) Issuer() string {
	return s.jwtService.Issuer()
}

func NewService(
	store identity.Store,
	revCache cache.RevocationCache,
	jwtService *jwt.TokenService,
	tokenHasher *cryptography.TokenHasher,
	defaultAccTTL time.Duration,
	defaultRefTTL time.Duration,
) *Service {
	return &Service{
		store:         store,
		revCache:      revCache,
		jwtService:    jwtService,
		tokenHasher:   tokenHasher,
		defaultAccTTL: defaultAccTTL,
		defaultRefTTL: defaultRefTTL,
	}
}

func (s *Service) IssueSessionTokens(
	ctx context.Context,
	user identity.User,
	client identity.OAuthClient,
	session identity.UserSession,
	scopes []string,
) (TokenPair, error) {
	return s.IssueSessionTokensWithOptions(ctx, user, client, session, scopes, "", "")
}

func (s *Service) IssueSessionTokensWithNonce(
	ctx context.Context,
	user identity.User,
	client identity.OAuthClient,
	session identity.UserSession,
	scopes []string,
	nonce string,
) (TokenPair, error) {
	return s.IssueSessionTokensWithOptions(ctx, user, client, session, scopes, nonce, "")
}

func (s *Service) IssueSessionTokensWithOptions(
	ctx context.Context,
	user identity.User,
	client identity.OAuthClient,
	session identity.UserSession,
	scopes []string,
	nonce string,
	dpopJKT string,
) (TokenPair, error) {
	if client.RequireDPoP && dpopJKT == "" {
		return TokenPair{}, identity.ErrDPoPRequired
	}
	accTTL := s.accessTTL(client)
	refTTL := s.refreshTTL(client)
	scopeStr := strings.Join(scopes, " ")

	authz := s.resolveUserAuthz(ctx, user.ID, client.ApplicationID)
	tenantID := effectiveTenantID(user.TenantID)
	accessJWT, _, err := s.jwtService.IssueAccessTokenFull(
		user.ID,
		client.ClientID,
		tenantID,
		session.ID,
		"user",
		session.AMR,
		client.AllowedAudiences,
		scopeStr,
		authz.Roles,
		authz.Permissions,
		authz.DeniedPermissions,
		authz.Groups,
		accTTL,
		jwt.AccessTokenOptions{
			AuthTime: sessionAuthTime(session),
			DPoPJKT:  dpopJKT,
		},
	)
	if err != nil {
		return TokenPair{}, err
	}

	idToken, err := s.issueIDTokenIfOpenID(user, client.ClientID, tenantID, session, accessJWT, scopes, nonce, accTTL)
	if err != nil {
		return TokenPair{}, err
	}

	rawRefresh, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return TokenPair{}, err
	}

	now := time.Now().UTC()
	fam := identity.RefreshTokenFamily{
		ID:         uuid.NewString(),
		UserID:     user.ID,
		ClientUUID: client.ID,
		SessionID:  session.ID,
		CreatedAt:  now,
	}
	rt := identity.RefreshToken{
		ID:         uuid.NewString(),
		FamilyID:   fam.ID,
		UserID:     user.ID,
		ClientUUID: client.ID,
		SessionID:  session.ID,
		TokenHash:  s.tokenHasher.HashRefreshToken(rawRefresh),
		Scopes:     scopes,
		DPoPJKT:    dpopJKT,
		IssuedAt:   now,
		ExpiresAt:  now.Add(refTTL),
	}
	if err := s.store.CreateRefreshTokenFamilyAndInitialToken(ctx, fam, rt); err != nil {
		return TokenPair{}, err
	}

	tokType := "Bearer"
	if dpopJKT != "" {
		tokType = "DPoP"
	}
	return TokenPair{
		AccessToken:  accessJWT,
		IDToken:      idToken,
		TokenType:    tokType,
		ExpiresIn:    int64(accTTL.Seconds()),
		RefreshToken: rawRefresh,
		Scope:        scopeStr,
		SessionID:    session.ID,
	}, nil
}

// Refresh performs single-transaction refresh token validation, reuse detection, and rotation.
func (s *Service) Refresh(ctx context.Context, client identity.OAuthClient, rawRefreshToken string) (TokenPair, error) {
	return s.RefreshWithDPoP(ctx, client, rawRefreshToken, "")
}

// RefreshWithDPoP validates refresh token ownership, DPoP proof key binding if bound/required, and rotates atomically.
func (s *Service) RefreshWithDPoP(ctx context.Context, client identity.OAuthClient, rawRefreshToken, dpopJKT string) (TokenPair, error) {
	if _, err := clients.ValidateGrantAndScopes(client, "refresh_token", nil); err != nil {
		return TokenPair{}, err
	}
	if client.RequireDPoP && dpopJKT == "" {
		return TokenPair{}, identity.ErrDPoPRequired
	}
	if rawRefreshToken == "" {
		return TokenPair{}, identity.ErrInvalidCredentials
	}

	rawNext, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return TokenPair{}, err
	}

	now := time.Now().UTC()
	skipRotation := !client.AllowRefreshRotation
	res, err := s.store.RotateRefreshTokenAtomic(ctx, identity.RotateRefreshParams{
		TokenHash:          s.tokenHasher.HashRefreshToken(rawRefreshToken),
		ExpectedClientUUID: client.ID,
		ExpectedDPoPJKT:    dpopJKT,
		NewTokenID:         uuid.NewString(),
		NewTokenHash:       s.tokenHasher.HashRefreshToken(rawNext),
		NewExpiresAt:       now.Add(s.refreshTTL(client)),
		Now:                now,
		SkipRotation:       skipRotation,
	})
	if err != nil {
		if errors.Is(err, identity.ErrTokenReused) {
			s.metrics.RecordTokenRefresh("reused")
			if s.revCache != nil && res.Session.ID != "" {
				s.revCache.MarkSessionRevoked(ctx, res.Session.ID, time.Until(res.Session.ExpiresAt))
			}
		} else {
			s.metrics.RecordTokenRefresh("invalid")
		}
		return TokenPair{}, err
	}

	effectiveJKT := res.RotatedToken.DPoPJKT
	if effectiveJKT == "" && dpopJKT != "" {
		effectiveJKT = dpopJKT
	}

	accTTL := s.accessTTL(client)
	scopeStr := strings.Join(res.RotatedToken.Scopes, " ")
	authz := s.resolveUserAuthz(ctx, res.User.ID, client.ApplicationID)
	tenantID := effectiveTenantID(res.User.TenantID)
	accessJWT, _, err := s.jwtService.IssueAccessTokenFull(
		res.User.ID,
		client.ClientID,
		tenantID,
		res.Session.ID,
		"user",
		res.Session.AMR,
		client.AllowedAudiences,
		scopeStr,
		authz.Roles,
		authz.Permissions,
		authz.DeniedPermissions,
		authz.Groups,
		accTTL,
		jwt.AccessTokenOptions{
			AuthTime: sessionAuthTime(res.Session),
			DPoPJKT:  effectiveJKT,
		},
	)
	if err != nil {
		return TokenPair{}, err
	}

	idToken, err := s.issueIDTokenIfOpenID(res.User, client.ClientID, tenantID, res.Session, accessJWT, res.RotatedToken.Scopes, "", accTTL)
	if err != nil {
		return TokenPair{}, err
	}

	outRefresh := rawNext
	if skipRotation {
		outRefresh = rawRefreshToken
	}

	tokType := "Bearer"
	if effectiveJKT != "" {
		tokType = "DPoP"
	}
	s.metrics.RecordTokenRefresh("success")
	return TokenPair{
		AccessToken:  accessJWT,
		IDToken:      idToken,
		TokenType:    tokType,
		ExpiresIn:    int64(accTTL.Seconds()),
		RefreshToken: outRefresh,
		Scope:        scopeStr,
		SessionID:    res.Session.ID,
	}, nil
}

// IssueClientCredentials issues an M2M access token for confidential backend clients.
func (s *Service) IssueClientCredentials(ctx context.Context, client identity.OAuthClient, requestedScopes []string) (TokenPair, error) {
	return s.IssueClientCredentialsWithDPoP(ctx, client, requestedScopes, "")
}

// IssueClientCredentialsWithDPoP issues a sender-constrained M2M access token bound to dpopJKT when provided.
func (s *Service) IssueClientCredentialsWithDPoP(ctx context.Context, client identity.OAuthClient, requestedScopes []string, dpopJKT string) (TokenPair, error) {
	if client.ClientType != identity.ClientTypeConfidential {
		return TokenPair{}, identity.ErrUnauthorizedClient
	}
	if client.RequireDPoP && dpopJKT == "" {
		return TokenPair{}, identity.ErrDPoPRequired
	}
	scopes, err := clients.ValidateGrantAndScopes(client, "client_credentials", requestedScopes)
	if err != nil {
		return TokenPair{}, err
	}

	accTTL := s.accessTTL(client)
	scopeStr := strings.Join(scopes, " ")
	authz := s.resolveClientAuthz(ctx, client.ID)
	tenantID := s.resolveClientTenantID(ctx, client.ApplicationID)
	accessJWT, _, err := s.jwtService.IssueAccessTokenFull(
		"client:"+client.ClientID,
		client.ClientID,
		tenantID,
		"",
		"m2m",
		nil,
		client.AllowedAudiences,
		scopeStr,
		authz.Roles,
		authz.Permissions,
		authz.DeniedPermissions,
		nil,
		accTTL,
		jwt.AccessTokenOptions{DPoPJKT: dpopJKT},
	)
	if err != nil {
		return TokenPair{}, err
	}
	tokType := "Bearer"
	if dpopJKT != "" {
		tokType = "DPoP"
	}
	return TokenPair{
		AccessToken: accessJWT,
		TokenType:   tokType,
		ExpiresIn:   int64(accTTL.Seconds()),
		Scope:       scopeStr,
	}, nil
}

// VerifyDPoPProof validates an incoming RFC 9449 DPoP proof JWT with distributed JTI replay checks.
func (s *Service) VerifyDPoPProof(ctx context.Context, rawProof, method, htu, accessToken string) (jwt.DPoPProofResult, error) {
	var replay jwt.DPoPReplayChecker
	if s.revCache != nil {
		replay = s.revCache
	}
	return jwt.VerifyDPoPProof(ctx, rawProof, method, htu, accessToken, replay)
}

func sessionAuthTime(sess identity.UserSession) time.Time {
	if !sess.AuthTime.IsZero() {
		return sess.AuthTime
	}
	return sess.CreatedAt
}

// Introspect validates a JWT access token against JWKS, Redis revocation cache, JTI blocklist, session status, and live RBAC state.
func (s *Service) Introspect(ctx context.Context, accessToken string) IntrospectionResult {
	claims, err := s.VerifyAccessToken(ctx, accessToken)
	if err != nil {
		return IntrospectionResult{Active: false}
	}
	return s.buildIntrospectionResult(ctx, claims)
}

// IntrospectForClient scopes token introspection so a caller client can only inspect tokens it issued,
// tokens targeting callerClient in aud, or when callerClient holds the iam:introspect scope.
func (s *Service) IntrospectForClient(ctx context.Context, callerClient identity.OAuthClient, accessToken string) IntrospectionResult {
	claims, err := s.VerifyAccessToken(ctx, accessToken)
	if err != nil {
		return IntrospectionResult{Active: false}
	}
	if !callerAuthorizedToIntrospect(callerClient, claims) {
		return IntrospectionResult{Active: false}
	}
	return s.buildIntrospectionResult(ctx, claims)
}

func (s *Service) buildIntrospectionResult(ctx context.Context, claims jwt.AccessTokenClaims) IntrospectionResult {
	roles := claims.Roles
	perms := claims.Permissions
	denied := claims.DeniedPermissions
	groups := claims.Groups

	if s.store != nil {
		if claims.TokenUse == "m2m" || strings.HasPrefix(claims.Subject, "client:") {
			if client, err := s.store.GetClientByClientID(ctx, claims.ClientID); err == nil {
				live := s.resolveClientAuthz(ctx, client.ID)
				roles = live.Roles
				perms = live.Permissions
				denied = live.DeniedPermissions
			}
		} else {
			appID := ""
			if claims.ClientID != "" {
				if client, err := s.store.GetClientByClientID(ctx, claims.ClientID); err == nil {
					appID = client.ApplicationID
				}
			}
			live := s.resolveUserAuthz(ctx, claims.Subject, appID)
			roles = live.Roles
			perms = live.Permissions
			denied = live.DeniedPermissions
			groups = live.Groups
		}
	}

	return IntrospectionResult{
		Active:             true,
		Subject:            claims.Subject,
		ClientID:           claims.ClientID,
		TenantID:           claims.TenantID,
		Audience:           claims.Audience,
		TokenUse:           claims.TokenUse,
		Scope:              claims.Scope,
		Roles:              roles,
		Permissions:        perms,
		DeniedPermissions:  denied,
		PermissionsOmitted: claims.PermissionsOmitted,
		Groups:             groups,
		AMR:                claims.AMR,
		SessionID:          claims.SessionID,
		JTI:                claims.JTI,
		ExpiresAt:          claims.ExpiresAt,
		IssuedAt:           claims.IssuedAt,
		Issuer:             claims.Issuer,
	}
}

func callerAuthorizedToIntrospect(caller identity.OAuthClient, claims jwt.AccessTokenClaims) bool {
	if claims.ClientID == caller.ClientID {
		return true
	}
	for _, aud := range claims.Audience {
		if aud == caller.ClientID {
			return true
		}
	}
	for _, sc := range caller.AllowedScopes {
		if sc == "iam:introspect" {
			return true
		}
	}
	return false
}

// Revoke revokes a token on behalf of internal logout/session termination (no caller client constraint).
func (s *Service) Revoke(ctx context.Context, tokenStr, tokenTypeHint, reason string) error {
	return s.revokeInternal(ctx, nil, tokenStr, tokenTypeHint, reason)
}

// RevokeForClient revokes a refresh or access token only if it was issued to callerClient,
// preventing cross-client token revocation.
func (s *Service) RevokeForClient(ctx context.Context, callerClient identity.OAuthClient, tokenStr, tokenTypeHint, reason string) error {
	return s.revokeInternal(ctx, &callerClient, tokenStr, tokenTypeHint, reason)
}

func (s *Service) revokeInternal(ctx context.Context, callerClient *identity.OAuthClient, tokenStr, tokenTypeHint, reason string) error {
	if tokenStr == "" {
		return nil
	}
	var expectedClientUUID string
	if callerClient != nil {
		expectedClientUUID = callerClient.ID
	}

	if tokenTypeHint != "access_token" {
		hash := s.tokenHasher.HashRefreshToken(tokenStr)
		err := s.store.RevokeRefreshTokenByHash(ctx, hash, expectedClientUUID)
		if err == nil {
			return nil
		}
		if errors.Is(err, identity.ErrUnauthorizedClient) {
			return identity.ErrUnauthorizedClient
		}
	}

	claims, err := s.jwtService.VerifyAccessToken(tokenStr, "")
	if err == nil {
		if callerClient != nil && claims.ClientID != callerClient.ClientID {
			return identity.ErrUnauthorizedClient
		}
		expAt := time.Unix(claims.ExpiresAt, 0).UTC()
		if err := s.store.RevokeAccessTokenJTI(ctx, identity.RevokedToken{
			JTI:       claims.JTI,
			TokenType: "access",
			Subject:   claims.Subject,
			ClientID:  claims.ClientID,
			ExpiresAt: expAt,
			RevokedAt: time.Now().UTC(),
			Reason:    reason,
		}); err != nil {
			return err
		}
		if s.revCache != nil {
			s.revCache.MarkJTIRevoked(ctx, claims.JTI, time.Until(expAt))
		}
	}
	return nil
}

func (s *Service) VerifyAccessToken(ctx context.Context, accessToken string) (jwt.AccessTokenClaims, error) {
	claims, err := s.jwtService.VerifyAccessToken(accessToken, "")
	if err != nil {
		return jwt.AccessTokenClaims{}, err
	}

	skipSessionActiveCache := false
	skipClientCache := false
	if s.revCache != nil {
		if s.revCache.IsJTIRevoked(ctx, claims.JTI) {
			return jwt.AccessTokenClaims{}, identity.ErrTokenRevoked
		}
		if revAfter, ok := s.revCache.GetUserRevokedAfter(ctx, claims.Subject); ok {
			if claims.IssuedAt < revAfter.Unix() {
				return jwt.AccessTokenClaims{}, identity.ErrTokenRevoked
			}
			if claims.IssuedAt == revAfter.Unix() {
				// Same-second boundary: fall through to authoritative session check so tokens
				// from revoked sessions fail while a fresh login in the same second succeeds.
				skipSessionActiveCache = true
			}
		}
		if cliRevAfter, ok := s.revCache.GetClientRevokedAfter(ctx, claims.ClientID); ok {
			if claims.IssuedAt < cliRevAfter.Unix() {
				return jwt.AccessTokenClaims{}, identity.ErrClientDisabled
			}
			if claims.IssuedAt == cliRevAfter.Unix() {
				skipClientCache = true
			}
		}
	}

	if claims.TokenUse == "m2m" || claims.SessionID == "" || skipClientCache {
		if c, err := s.store.GetClientByClientID(ctx, claims.ClientID); err != nil || c.Status != "active" {
			return jwt.AccessTokenClaims{}, identity.ErrClientDisabled
		}
	}

	revoked, err := s.store.IsAccessTokenRevoked(ctx, claims.JTI)
	if err != nil {
		return jwt.AccessTokenClaims{}, err
	}
	if revoked {
		if s.revCache != nil {
			s.revCache.MarkJTIRevoked(ctx, claims.JTI, time.Until(time.Unix(claims.ExpiresAt, 0).UTC()))
		}
		return jwt.AccessTokenClaims{}, identity.ErrTokenRevoked
	}

	if claims.SessionID != "" {
		if s.revCache != nil {
			if s.revCache.IsSessionRevoked(ctx, claims.SessionID) {
				return jwt.AccessTokenClaims{}, identity.ErrSessionRevoked
			}
			if !skipSessionActiveCache && s.revCache.IsSessionKnownActive(ctx, claims.SessionID) {
				return claims, nil
			}
		}

		sess, err := s.store.GetSession(ctx, claims.SessionID)
		if err != nil || sess.RevokedAt != nil || !sess.ExpiresAt.After(time.Now().UTC()) {
			if s.revCache != nil {
				s.revCache.MarkSessionRevoked(ctx, claims.SessionID, time.Until(time.Unix(claims.ExpiresAt, 0).UTC()))
			}
			return jwt.AccessTokenClaims{}, identity.ErrSessionRevoked
		}
		if s.revCache != nil {
			s.revCache.CacheSessionActive(ctx, claims.SessionID, time.Until(sess.ExpiresAt))
		}
	}

	return claims, nil
}

func (s *Service) accessTTL(c identity.OAuthClient) time.Duration {
	if c.AccessTokenTTLSeconds > 0 {
		return time.Duration(c.AccessTokenTTLSeconds) * time.Second
	}
	return s.defaultAccTTL
}

func (s *Service) refreshTTL(c identity.OAuthClient) time.Duration {
	if c.RefreshTokenTTLSeconds > 0 {
		return time.Duration(c.RefreshTokenTTLSeconds) * time.Second
	}
	return s.defaultRefTTL
}

func (s *Service) resolveUserAuthz(ctx context.Context, userID, appID string) identity.AuthorizationSummary {
	summary, err := s.store.ResolveUserAuthorization(ctx, userID, appID)
	if err != nil {
		return identity.AuthorizationSummary{Roles: []string{"user"}}
	}
	summary.Roles = prependUniqueRole(summary.Roles, "user")
	return summary
}

func (s *Service) resolveClientAuthz(ctx context.Context, clientUUID string) identity.AuthorizationSummary {
	summary, err := s.store.ResolveClientAuthorization(ctx, clientUUID)
	if err != nil {
		return identity.AuthorizationSummary{Roles: []string{"service"}}
	}
	summary.Roles = prependUniqueRole(summary.Roles, "service")
	return summary
}

func prependUniqueRole(roles []string, base string) []string {
	for _, r := range roles {
		if r == base {
			return roles
		}
	}
	out := make([]string, 0, len(roles)+1)
	out = append(out, base)
	out = append(out, roles...)
	return out
}

func effectiveTenantID(tid string) string {
	if strings.TrimSpace(tid) == "" {
		return identity.DefaultTenantID
	}
	return tid
}

func (s *Service) resolveClientTenantID(ctx context.Context, appID string) string {
	if s.store != nil && appID != "" {
		if app, err := s.store.GetApplicationByID(ctx, appID); err == nil && app.TenantID != "" {
			return app.TenantID
		}
	}
	return identity.DefaultTenantID
}

func (s *Service) issueIDTokenIfOpenID(
	user identity.User,
	clientID string,
	tenantID string,
	session identity.UserSession,
	accessJWT string,
	scopes []string,
	nonce string,
	ttl time.Duration,
) (string, error) {
	if !HasScope(scopes, "openid") {
		return "", nil
	}
	idToken, _, err := s.jwtService.IssueIDToken(jwt.IDTokenInput{
		Subject:        user.ID,
		ClientID:       clientID,
		TenantID:       tenantID,
		SessionID:      session.ID,
		AuthTime:       session.CreatedAt,
		Nonce:          nonce,
		AccessToken:    accessJWT,
		AMR:            session.AMR,
		Email:          user.Email,
		EmailVerified:  user.EmailVerified,
		DisplayName:    user.DisplayName,
		GivenName:      user.GivenName,
		FamilyName:     user.FamilyName,
		IncludeEmail:   HasScope(scopes, "email"),
		IncludeProfile: HasScope(scopes, "profile"),
		TTL:            ttl,
	})
	return idToken, err
}

// HasScope reports whether a requested or granted scope slice contains target.
func HasScope(scopes []string, target string) bool {
	for _, sc := range scopes {
		if sc == target {
			return true
		}
	}
	return false
}
