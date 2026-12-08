package jwt

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
)

var (
	ErrInvalidToken    = errors.New("invalid token")
	ErrTokenExpired    = errors.New("token expired")
	ErrUnknownKeyID    = errors.New("unknown or retired signing key id")
	ErrInvalidAudience = errors.New("token audience mismatch")
	ErrInvalidIssuer   = errors.New("token issuer mismatch")
)

// ConfirmationClaim carries RFC 7800 / RFC 9449 proof-of-possession key confirmation (cnf.jkt).
type ConfirmationClaim struct {
	JKT string `json:"jkt"`
}

// AccessTokenClaims represents the standardized JWT claims issued by the Identity & Token Service.
type AccessTokenClaims struct {
	Issuer             string             `json:"iss"`
	Subject            string             `json:"sub"`
	Audience           []string           `json:"aud,omitempty"`
	IssuedAt           int64              `json:"iat"`
	AuthTime           int64              `json:"auth_time,omitempty"`
	NotBefore          int64              `json:"nbf"`
	ExpiresAt          int64              `json:"exp"`
	JTI                string             `json:"jti"`
	ClientID           string             `json:"client_id"`
	TenantID           string             `json:"tenant_id,omitempty"`
	TokenUse           string             `json:"token_use,omitempty"`
	Scope              string             `json:"scope,omitempty"`
	Roles              []string           `json:"roles,omitempty"`
	Permissions        []string           `json:"permissions,omitempty"`
	DeniedPermissions  []string           `json:"denied_permissions,omitempty"`
	PermissionsOmitted bool               `json:"permissions_omitted,omitempty"`
	Groups             []string           `json:"groups,omitempty"`
	AMR                []string           `json:"amr,omitempty"`
	SessionID          string             `json:"sid,omitempty"`
	Confirmation       *ConfirmationClaim `json:"cnf,omitempty"`
}

// AccessTokenOptions supplies optional security-context claims for access token minting.
type AccessTokenOptions struct {
	AuthTime time.Time
	DPoPJKT  string
}

// HasPermissionWithDeny evaluates allow permissions against explicit deny overrides (deny always wins).
func HasPermissionWithDeny(held, denied []string, required string) bool {
	if HasPermission(denied, required) {
		return false
	}
	return HasPermission(held, required)
}

// CompactPermissions deduplicates, sorts, and removes redundant permissions already covered by wildcards.
func CompactPermissions(perms []string) []string {
	if len(perms) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(perms))
	unique := make([]string, 0, len(perms))
	for _, raw := range perms {
		p := strings.TrimSpace(raw)
		if p == "" || seen[p] {
			continue
		}
		if p == "*" {
			return []string{"*"}
		}
		seen[p] = true
		unique = append(unique, p)
	}
	sort.Strings(unique)

	compacted := make([]string, 0, len(unique))
	for _, p := range unique {
		covered := false
		for _, candidate := range unique {
			if candidate == p {
				continue
			}
			if (strings.HasSuffix(candidate, ":*") || candidate == "iam:admin") && HasPermission([]string{candidate}, p) {
				covered = true
				break
			}
		}
		if !covered {
			compacted = append(compacted, p)
		}
	}
	return compacted
}

// HasPermission evaluates whether any held permission satisfies required,
// supporting "*" superuser wildcards, "<prefix>:*" prefix wildcards, and "iam:admin" for "iam:*" scopes.
func HasPermission(held []string, required string) bool {
	req := strings.TrimSpace(required)
	if req == "" {
		return true
	}
	for _, p := range held {
		if p == "*" || p == req {
			return true
		}
		if p == "iam:admin" && strings.HasPrefix(req, "iam:") {
			return true
		}
		if strings.HasSuffix(p, ":*") && strings.HasPrefix(req, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

// HasRole checks whether roles contains required.
func HasRole(roles []string, required string) bool {
	req := strings.TrimSpace(required)
	if req == "" {
		return true
	}
	for _, r := range roles {
		if r == req {
			return true
		}
	}
	return false
}

// HasMFA returns true if amr indicates second-factor authentication occurred in the session.
func HasMFA(amr []string) bool {
	for _, m := range amr {
		switch strings.ToLower(strings.TrimSpace(m)) {
		case "mfa", "totp", "recovery_code", "webauthn", "hwk", "otp":
			return true
		}
	}
	return false
}

const defaultMaxJWTPermissions = 50

// TokenService issues and verifies asymmetric JWT access tokens using KeyProvider.
type TokenService struct {
	issuer         string
	keyProvider    KeyProvider
	maxPermissions int
}

// NewTokenService builds a TokenService bound to the given issuer URI and KeyProvider.
func NewTokenService(issuer string, keyProvider KeyProvider) *TokenService {
	return &TokenService{
		issuer:         issuer,
		keyProvider:    keyProvider,
		maxPermissions: defaultMaxJWTPermissions,
	}
}

// SetMaxJWTPermissions configures the permission count threshold above which JWT claims omit inline permissions.
func (ts *TokenService) SetMaxJWTPermissions(limit int) {
	if limit > 0 {
		ts.maxPermissions = limit
	}
}

func (ts *TokenService) effectiveMaxPermissions() int {
	if ts.maxPermissions > 0 {
		return ts.maxPermissions
	}
	return defaultMaxJWTPermissions
}

// IssueAccessToken signs a new short-lived JWT access token with an active asymmetric key and kid header.
func (ts *TokenService) IssueAccessToken(
	subject string,
	clientID string,
	sessionID string,
	audiences []string,
	scope string,
	roles []string,
	ttl time.Duration,
) (tokenString string, claims AccessTokenClaims, err error) {
	tokenUse := "user"
	if sessionID == "" {
		tokenUse = "m2m"
	}
	return ts.IssueAccessTokenWithContext(subject, clientID, sessionID, tokenUse, nil, audiences, scope, roles, ttl)
}

// IssueAccessTokenWithContext signs a new short-lived JWT access token carrying token_use and AMR claims.
func (ts *TokenService) IssueAccessTokenWithContext(
	subject string,
	clientID string,
	sessionID string,
	tokenUse string,
	amr []string,
	audiences []string,
	scope string,
	roles []string,
	ttl time.Duration,
) (tokenString string, claims AccessTokenClaims, err error) {
	return ts.IssueAccessTokenWithAuthz(subject, clientID, sessionID, tokenUse, amr, audiences, scope, roles, nil, nil, ttl)
}

// IssueAccessTokenWithAuthz signs a JWT access token embedding full RBAC roles, permissions, and groups.
func (ts *TokenService) IssueAccessTokenWithAuthz(
	subject string,
	clientID string,
	sessionID string,
	tokenUse string,
	amr []string,
	audiences []string,
	scope string,
	roles []string,
	permissions []string,
	groups []string,
	ttl time.Duration,
) (tokenString string, claims AccessTokenClaims, err error) {
	return ts.IssueAccessTokenWithFullAuthz(subject, clientID, sessionID, tokenUse, amr, audiences, scope, roles, permissions, nil, groups, ttl)
}

// IssueAccessTokenWithFullAuthz signs a JWT access token with compacted allow/deny permissions and header-bloat overflow protection.
func (ts *TokenService) IssueAccessTokenWithFullAuthz(
	subject string,
	clientID string,
	sessionID string,
	tokenUse string,
	amr []string,
	audiences []string,
	scope string,
	roles []string,
	permissions []string,
	deniedPermissions []string,
	groups []string,
	ttl time.Duration,
) (tokenString string, claims AccessTokenClaims, err error) {
	return ts.IssueAccessTokenWithTenantAuthz(subject, clientID, "", sessionID, tokenUse, amr, audiences, scope, roles, permissions, deniedPermissions, groups, ttl)
}

// IssueAccessTokenWithTenantAuthz signs a tenant-scoped JWT access token embedding compacted RBAC claims.
func (ts *TokenService) IssueAccessTokenWithTenantAuthz(
	subject string,
	clientID string,
	tenantID string,
	sessionID string,
	tokenUse string,
	amr []string,
	audiences []string,
	scope string,
	roles []string,
	permissions []string,
	deniedPermissions []string,
	groups []string,
	ttl time.Duration,
) (tokenString string, claims AccessTokenClaims, err error) {
	return ts.IssueAccessTokenFull(subject, clientID, tenantID, sessionID, tokenUse, amr, audiences, scope, roles, permissions, deniedPermissions, groups, ttl, AccessTokenOptions{})
}

// IssueAccessTokenFull signs an access token with full tenant RBAC claims, auth_time, and optional DPoP cnf.jkt binding.
func (ts *TokenService) IssueAccessTokenFull(
	subject string,
	clientID string,
	tenantID string,
	sessionID string,
	tokenUse string,
	amr []string,
	audiences []string,
	scope string,
	roles []string,
	permissions []string,
	deniedPermissions []string,
	groups []string,
	ttl time.Duration,
	opt AccessTokenOptions,
) (tokenString string, claims AccessTokenClaims, err error) {
	kid, alg, signer, err := ts.keyProvider.ActiveSigningKey()
	if err != nil {
		return "", AccessTokenClaims{}, err
	}

	compPerms := CompactPermissions(permissions)
	compDenied := CompactPermissions(deniedPermissions)
	omitted := false
	if len(compPerms) > ts.effectiveMaxPermissions() || estimateClaimsSize(compPerms)+estimateClaimsSize(groups) > 2048 {
		compPerms = nil
		groups = nil
		omitted = true
	}

	now := time.Now().UTC()
	var authUnix int64
	if !opt.AuthTime.IsZero() {
		authUnix = opt.AuthTime.UTC().Unix()
	}
	var cnf *ConfirmationClaim
	if jkt := strings.TrimSpace(opt.DPoPJKT); jkt != "" {
		cnf = &ConfirmationClaim{JKT: jkt}
	}
	claims = AccessTokenClaims{
		Issuer:             ts.issuer,
		Subject:            subject,
		Audience:           audiences,
		IssuedAt:           now.Unix(),
		AuthTime:           authUnix,
		NotBefore:          now.Unix(),
		ExpiresAt:          now.Add(ttl).Unix(),
		JTI:                uuid.NewString(),
		ClientID:           clientID,
		TenantID:           tenantID,
		TokenUse:           tokenUse,
		Scope:              scope,
		Roles:              roles,
		Permissions:        compPerms,
		DeniedPermissions:  compDenied,
		PermissionsOmitted: omitted,
		Groups:             groups,
		AMR:                amr,
		SessionID:          sessionID,
		Confirmation:       cnf,
	}

	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid)
	joseSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: signer}, opts)
	if err != nil {
		return "", AccessTokenClaims{}, fmt.Errorf("create jose signer: %w", err)
	}

	raw, err := josejwt.Signed(joseSigner).Claims(claims).Serialize()
	if err != nil {
		return "", AccessTokenClaims{}, fmt.Errorf("sign jwt: %w", err)
	}
	return raw, claims, nil
}

func estimateClaimsSize(items []string) int {
	total := 0
	for _, s := range items {
		total += len(s) + 3
	}
	return total
}

// Issuer returns the configured canonical issuer URI.
func (ts *TokenService) Issuer() string {
	return ts.issuer
}

// IDTokenClaims represents OIDC Core 1.0 ID Token claims strictly scoped to identity attributes.
type IDTokenClaims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      string   `json:"aud"`
	ExpiresAt     int64    `json:"exp"`
	IssuedAt      int64    `json:"iat"`
	AuthTime      int64    `json:"auth_time,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
	ATHash        string   `json:"at_hash,omitempty"`
	JTI           string   `json:"jti"`
	SessionID     string   `json:"sid,omitempty"`
	TenantID      string   `json:"tenant_id,omitempty"`
	AMR           []string `json:"amr,omitempty"`
	Email         string   `json:"email,omitempty"`
	EmailVerified *bool    `json:"email_verified,omitempty"`
	Name          string   `json:"name,omitempty"`
	GivenName     string   `json:"given_name,omitempty"`
	FamilyName    string   `json:"family_name,omitempty"`
}

// IDTokenInput provides inputs for signing a scope-filtered OIDC ID Token.
type IDTokenInput struct {
	Subject       string
	ClientID      string
	TenantID      string
	SessionID     string
	AuthTime      time.Time
	Nonce         string
	AccessToken   string
	AMR           []string
	Email         string
	EmailVerified bool
	DisplayName   string
	GivenName     string
	FamilyName    string
	IncludeEmail  bool
	IncludeProfile bool
	TTL           time.Duration
}

// ComputeATHash computes the OIDC Core §3.1.3.6 at_hash claim for RS256/ES256 (SHA-256 left half base64url).
func ComputeATHash(accessToken string) string {
	if accessToken == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:sha256.Size/2])
}

// IssueIDToken signs a short-lived OIDC ID Token strictly bound to ClientID aud, at_hash, and optional nonce.
func (ts *TokenService) IssueIDToken(in IDTokenInput) (string, IDTokenClaims, error) {
	kid, alg, signer, err := ts.keyProvider.ActiveSigningKey()
	if err != nil {
		return "", IDTokenClaims{}, err
	}

	now := time.Now().UTC()
	var authUnix int64
	if !in.AuthTime.IsZero() {
		authUnix = in.AuthTime.UTC().Unix()
	}

	claims := IDTokenClaims{
		Issuer:    ts.issuer,
		Subject:   in.Subject,
		Audience:  in.ClientID,
		ExpiresAt: now.Add(in.TTL).Unix(),
		IssuedAt:  now.Unix(),
		AuthTime:  authUnix,
		Nonce:     strings.TrimSpace(in.Nonce),
		ATHash:    ComputeATHash(in.AccessToken),
		JTI:       uuid.NewString(),
		SessionID: in.SessionID,
		TenantID:  in.TenantID,
		AMR:       in.AMR,
	}
	if in.IncludeEmail && in.Email != "" {
		claims.Email = in.Email
		ev := in.EmailVerified
		claims.EmailVerified = &ev
	}
	if in.IncludeProfile {
		claims.Name = in.DisplayName
		claims.GivenName = in.GivenName
		claims.FamilyName = in.FamilyName
	}

	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid)
	joseSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: signer}, opts)
	if err != nil {
		return "", IDTokenClaims{}, fmt.Errorf("create jose signer: %w", err)
	}
	raw, err := josejwt.Signed(joseSigner).Claims(claims).Serialize()
	if err != nil {
		return "", IDTokenClaims{}, fmt.Errorf("sign id_token: %w", err)
	}
	return raw, claims, nil
}

// VerifyIDToken validates an OIDC ID Token signature, kid, algorithm, issuer, expiration, audience, and nonce.
func (ts *TokenService) VerifyIDToken(tokenString, expectedClientID, expectedNonce string) (IDTokenClaims, error) {
	parsed, err := josejwt.ParseSigned(tokenString, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return IDTokenClaims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if len(parsed.Headers) == 0 || parsed.Headers[0].KeyID == "" {
		return IDTokenClaims{}, fmt.Errorf("%w: missing kid header", ErrInvalidToken)
	}

	kid := parsed.Headers[0].KeyID
	pubKey, ok := ts.keyProvider.VerificationKey(kid)
	if !ok {
		return IDTokenClaims{}, ErrUnknownKeyID
	}
	if pubKey.Algorithm != "" && parsed.Headers[0].Algorithm != pubKey.Algorithm {
		return IDTokenClaims{}, fmt.Errorf("%w: algorithm mismatch", ErrInvalidToken)
	}

	var claims IDTokenClaims
	if err := parsed.Claims(pubKey.Key, &claims); err != nil {
		return IDTokenClaims{}, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}
	if claims.Issuer != ts.issuer {
		return IDTokenClaims{}, ErrInvalidIssuer
	}
	if claims.ExpiresAt <= time.Now().UTC().Unix() {
		return IDTokenClaims{}, ErrTokenExpired
	}
	if expectedClientID != "" && claims.Audience != expectedClientID {
		return IDTokenClaims{}, ErrInvalidAudience
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return IDTokenClaims{}, fmt.Errorf("%w: nonce mismatch", ErrInvalidToken)
	}
	return claims, nil
}

// VerifyAccessToken validates cryptographic signature, algorithm, kid, issuer, expiration, and optional audience.
func (ts *TokenService) VerifyAccessToken(tokenString string, expectedAudience string) (AccessTokenClaims, error) {
	parsed, err := josejwt.ParseSigned(tokenString, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return AccessTokenClaims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if len(parsed.Headers) == 0 || parsed.Headers[0].KeyID == "" {
		return AccessTokenClaims{}, fmt.Errorf("%w: missing kid header", ErrInvalidToken)
	}

	kid := parsed.Headers[0].KeyID
	pubKey, ok := ts.keyProvider.VerificationKey(kid)
	if !ok {
		return AccessTokenClaims{}, ErrUnknownKeyID
	}
	if pubKey.Algorithm != "" && parsed.Headers[0].Algorithm != pubKey.Algorithm {
		return AccessTokenClaims{}, fmt.Errorf("%w: algorithm mismatch", ErrInvalidToken)
	}

	var claims AccessTokenClaims
	if err := parsed.Claims(pubKey.Key, &claims); err != nil {
		return AccessTokenClaims{}, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	if claims.Issuer != ts.issuer {
		return AccessTokenClaims{}, ErrInvalidIssuer
	}

	now := time.Now().UTC().Unix()
	if claims.ExpiresAt <= now {
		return AccessTokenClaims{}, ErrTokenExpired
	}
	if claims.NotBefore > now+5 {
		return AccessTokenClaims{}, fmt.Errorf("%w: token not yet valid", ErrInvalidToken)
	}

	if expectedAudience != "" {
		matched := false
		for _, aud := range claims.Audience {
			if aud == expectedAudience {
				matched = true
				break
			}
		}
		if !matched {
			return AccessTokenClaims{}, ErrInvalidAudience
		}
	}

	return claims, nil
}
