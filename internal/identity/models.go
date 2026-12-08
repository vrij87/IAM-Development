package identity

import (
	"errors"
	"strings"
	"time"
)

var (
	ErrNotFound              = errors.New("not found")
	ErrAlreadyExists         = errors.New("already exists")
	ErrValidation            = errors.New("validation error")
	ErrInvalidCredentials    = errors.New("invalid credentials")
	ErrUserNotActive         = errors.New("user account is not active")
	ErrClientDisabled        = errors.New("client is disabled")
	ErrUnauthorizedClient    = errors.New("client authentication failed")
	ErrGrantNotAllowed       = errors.New("grant type not allowed for client")
	ErrScopeNotAllowed       = errors.New("requested scope is not allowed for client")
	ErrTokenRevoked          = errors.New("token has been revoked")
	ErrTokenReused           = errors.New("refresh token reuse detected; family revoked")
	ErrSessionRevoked        = errors.New("session has been revoked")
	ErrRateLimited           = errors.New("too many attempts; please try again later")
	ErrInvalidRedirectURI    = errors.New("redirect_uri is not allowlisted")
	ErrRegistrationDisabled  = errors.New("self-registration is disabled")
	ErrInvalidInvite         = errors.New("invalid or expired registration invite")
	ErrMFARequired           = errors.New("mfa verification required")
	ErrMFAEnrollmentRequired = errors.New("client policy requires mfa enrollment")
	ErrInvalidMFACode        = errors.New("invalid mfa or recovery code")
	ErrChallengeInvalid      = errors.New("invalid, expired, or exhausted challenge")
	ErrProviderNotFound      = errors.New("identity provider not found")
	ErrAccountLinkRequired   = errors.New("email already exists; explicit verification required to link external identity")
	ErrStepUpRequired        = errors.New("fresh authentication or MFA step-up required")
	ErrEmailNotVerified      = errors.New("verified email address required by client policy")
	ErrDPoPRequired          = errors.New("dpop sender-constrained proof is required")
	ErrInvalidDPoP           = errors.New("invalid or replayed dpop proof")
	ErrDualControlRequired   = errors.New("two-person admin approval is required for this operation")
	ErrPATForbidden          = errors.New("personal access tokens are not permitted on this endpoint")
	ErrForbidden             = errors.New("forbidden")
)

type UserStatus string

const (
	UserStatusActive    UserStatus = "active"
	UserStatusSuspended UserStatus = "suspended"
	UserStatusDisabled  UserStatus = "disabled"
)

type ClientType string

const (
	ClientTypeConfidential ClientType = "confidential"
	ClientTypePublic       ClientType = "public"
)

const DefaultTenantID = "00000000-0000-4000-8000-000000000001"

type Tenant struct {
	ID        string    `db:"id" json:"id"`
	Slug      string    `db:"slug" json:"slug"`
	Name      string    `db:"name" json:"name"`
	Status    string    `db:"status" json:"status"`
	CreatedAt time.Time `db:"created_at" json:"created_at"`
	UpdatedAt time.Time `db:"updated_at" json:"updated_at"`
}

type User struct {
	ID            string         `db:"id" json:"id"`
	TenantID      string         `db:"tenant_id" json:"tenant_id"`
	Status        UserStatus     `db:"status" json:"status"`
	Email         string         `db:"email" json:"email"`
	Normalized    string         `db:"normalized_email" json:"-"`
	EmailVerified bool           `db:"is_verified" json:"email_verified"`
	DisplayName   string         `db:"display_name" json:"display_name"`
	GivenName     string         `db:"given_name" json:"given_name"`
	FamilyName    string         `db:"family_name" json:"family_name"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	PasswordHash  string         `db:"password_hash" json:"-"`
	CreatedAt     time.Time      `db:"created_at" json:"created_at"`
	UpdatedAt     time.Time      `db:"updated_at" json:"updated_at"`
}

type RegistrationInvite struct {
	ID              string     `db:"id" json:"id"`
	NormalizedEmail string     `db:"normalized_email" json:"email"`
	TokenHash       string     `db:"token_hash" json:"-"`
	InvitedBy       string     `db:"invited_by" json:"invited_by"`
	ExpiresAt       time.Time  `db:"expires_at" json:"expires_at"`
	UsedAt          *time.Time `db:"used_at" json:"used_at,omitempty"`
	CreatedAt       time.Time  `db:"created_at" json:"created_at"`
}

type Application struct {
	ID          string    `db:"id" json:"id"`
	TenantID    string    `db:"tenant_id" json:"tenant_id"`
	Slug        string    `db:"slug" json:"slug"`
	Name        string    `db:"name" json:"name"`
	Description string    `db:"description" json:"description"`
	Status      string    `db:"status" json:"status"`
	CreatedAt   time.Time `db:"created_at" json:"created_at"`
	UpdatedAt   time.Time `db:"updated_at" json:"updated_at"`
}

type OAuthClient struct {
	ID                     string     `db:"id" json:"id"`
	ApplicationID          string     `db:"application_id" json:"application_id"`
	ClientID               string     `db:"client_id" json:"client_id"`
	Name                   string     `db:"name" json:"name"`
	ClientType             ClientType `db:"client_type" json:"client_type"`
	AuthMethod             string     `db:"auth_method" json:"auth_method"`
	AllowedGrantTypes      []string   `json:"allowed_grant_types"`
	AllowedScopes          []string   `json:"allowed_scopes"`
	DefaultScopes          []string   `json:"default_scopes,omitempty"`
	AllowedAudiences       []string   `json:"allowed_audiences"`
	RedirectURIs           []string   `json:"redirect_uris"`
	AccessTokenTTLSeconds  int        `db:"access_token_ttl_seconds" json:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds int        `db:"refresh_token_ttl_seconds" json:"refresh_token_ttl_seconds"`
	RateLimitPerMin        int        `db:"rate_limit_per_min" json:"rate_limit_per_min"`
	Status                 string     `db:"status" json:"status"`
	RequireMFA             bool       `json:"require_mfa"`
	RequireVerifiedEmail   bool       `json:"require_verified_email"`
	RequireDPoP            bool       `json:"require_dpop"`
	AllowRefreshRotation   bool       `json:"allow_refresh_rotation"`
	CreatedAt              time.Time  `db:"created_at" json:"created_at"`
	UpdatedAt              time.Time  `db:"updated_at" json:"updated_at"`
}

type ClientSecret struct {
	ID         string     `db:"id" json:"id"`
	ClientUUID string     `db:"client_uuid" json:"client_uuid"`
	SecretHash string     `db:"secret_hash" json:"-"`
	KeyPrefix  string     `db:"key_prefix" json:"key_prefix"`
	Status     string     `db:"status" json:"status"`
	CreatedAt  time.Time  `db:"created_at" json:"created_at"`
	ExpiresAt  *time.Time `db:"expires_at" json:"expires_at,omitempty"`
	RevokedAt  *time.Time `db:"revoked_at" json:"revoked_at,omitempty"`
}

type UserSession struct {
	ID           string     `db:"id" json:"id"`
	UserID       string     `db:"user_id" json:"user_id"`
	ClientUUID   string     `db:"client_uuid" json:"client_uuid"`
	ClientID     string     `db:"client_id" json:"client_id"`
	AMR          []string   `db:"amr" json:"amr,omitempty"`
	IPAddress    string     `db:"ip_address" json:"ip_address"`
	UserAgent    string     `db:"user_agent" json:"user_agent"`
	DeviceLabel  string     `db:"device_label" json:"device_label"`
	AuthTime     time.Time  `db:"auth_time" json:"auth_time"`
	CreatedAt    time.Time  `db:"created_at" json:"created_at"`
	LastSeenAt   time.Time  `db:"last_seen_at" json:"last_seen_at"`
	ExpiresAt    time.Time  `db:"expires_at" json:"expires_at"`
	RevokedAt    *time.Time `db:"revoked_at" json:"revoked_at,omitempty"`
	RevokeReason string     `db:"revoke_reason" json:"revoke_reason,omitempty"`
}

type RefreshTokenFamily struct {
	ID            string     `db:"id"`
	UserID        string     `db:"user_id"`
	ClientUUID    string     `db:"client_uuid"`
	SessionID     string     `db:"session_id"`
	CompromisedAt *time.Time `db:"compromised_at"`
	RevokedAt     *time.Time `db:"revoked_at"`
	CreatedAt     time.Time  `db:"created_at"`
}

type RefreshToken struct {
	ID                string     `db:"id"`
	FamilyID          string     `db:"family_id"`
	UserID            string     `db:"user_id"`
	ClientUUID        string     `db:"client_uuid"`
	SessionID         string     `db:"session_id"`
	TokenHash         string     `db:"token_hash"`
	ParentTokenID     *string    `db:"parent_token_id"`
	ReplacedByTokenID *string    `db:"replaced_by_token_id"`
	Scopes            []string   `db:"scopes"`
	DPoPJKT           string     `db:"dpop_jkt"`
	IssuedAt          time.Time  `db:"issued_at"`
	ExpiresAt         time.Time  `db:"expires_at"`
	UsedAt            *time.Time `db:"used_at"`
	RevokedAt         *time.Time `db:"revoked_at"`
}

type RotateRefreshParams struct {
	TokenHash          string
	ExpectedClientUUID string
	ExpectedDPoPJKT    string
	NewTokenID         string
	NewTokenHash       string
	NewExpiresAt       time.Time
	Now                time.Time
	SkipRotation       bool
}

type RotateRefreshResult struct {
	RotatedToken RefreshToken
	User         User
	Session      UserSession
}

type RevokedToken struct {
	JTI       string    `db:"jti"`
	TokenType string    `db:"token_type"`
	Subject   string    `db:"subject"`
	ClientID  string    `db:"client_id"`
	ExpiresAt time.Time `db:"expires_at"`
	RevokedAt time.Time `db:"revoked_at"`
	Reason    string    `db:"reason"`
}

type AuthenticationAttempt struct {
	ID              string    `db:"id"`
	NormalizedEmail string    `db:"normalized_email"`
	ClientID        string    `db:"client_id"`
	IPAddress       string    `db:"ip_address"`
	UserAgent       string    `db:"user_agent"`
	Succeeded       bool      `db:"succeeded"`
	FailureReason   string    `db:"failure_reason"`
	CreatedAt       time.Time `db:"created_at"`
}

type MFAMethod struct {
	ID              string     `db:"id" json:"id"`
	UserID          string     `db:"user_id" json:"user_id"`
	MethodType      string     `db:"method_type" json:"method_type"`
	Label           string     `db:"label" json:"label"`
	CredentialID    string     `db:"credential_id" json:"credential_id,omitempty"`
	EncryptedSecret string     `db:"encrypted_secret" json:"-"`
	KeyVersion      int        `db:"key_version" json:"key_version"`
	Status          string     `db:"status" json:"status"`
	LastUsedStep    int64      `db:"last_used_step" json:"-"`
	CreatedAt       time.Time  `db:"created_at" json:"created_at"`
	ConfirmedAt     *time.Time `db:"confirmed_at" json:"confirmed_at,omitempty"`
	UpdatedAt       time.Time  `db:"updated_at" json:"updated_at"`
}

type RecoveryCode struct {
	ID        string     `db:"id"`
	UserID    string     `db:"user_id"`
	CodeHash  string     `db:"code_hash"`
	UsedAt    *time.Time `db:"used_at"`
	CreatedAt time.Time  `db:"created_at"`
}

type ChallengeType string

const (
	ChallengeMFA               ChallengeType = "mfa"
	ChallengePasswordReset     ChallengeType = "password_reset"
	ChallengeEmailVerification ChallengeType = "email_verification"
	ChallengeSocialState       ChallengeType = "social_state"
	ChallengeSocialCode        ChallengeType = "social_code"
	ChallengeAuthCode          ChallengeType = "authorization_code"
	ChallengeWebAuthnReg       ChallengeType = "webauthn_register"
	ChallengeWebAuthnAuth      ChallengeType = "webauthn_auth"
)

type AuthChallenge struct {
	ID                  string        `db:"id" json:"id"`
	ChallengeType       ChallengeType `db:"challenge_type" json:"challenge_type"`
	TokenHash           string        `db:"token_hash" json:"token_hash"`
	UserID              *string       `db:"user_id" json:"user_id,omitempty"`
	ClientUUID          *string       `db:"client_uuid" json:"client_uuid,omitempty"`
	Provider            string        `db:"provider" json:"provider,omitempty"`
	Nonce               string        `db:"nonce" json:"nonce,omitempty"`
	CodeVerifierEnc     string        `db:"code_verifier_enc" json:"code_verifier_enc,omitempty"`
	CodeChallenge       string        `db:"code_challenge" json:"code_challenge,omitempty"`
	CodeChallengeMethod string        `db:"code_challenge_method" json:"code_challenge_method,omitempty"`
	RedirectURI         string        `db:"redirect_uri" json:"redirect_uri,omitempty"`
	ResponseMode    string        `db:"response_mode" json:"response_mode,omitempty"`
	Scopes          []string      `db:"scopes" json:"scopes,omitempty"`
	IPAddress       string        `db:"ip_address" json:"ip_address,omitempty"`
	UserAgent       string        `db:"user_agent" json:"user_agent,omitempty"`
	Attempts        int           `db:"attempts" json:"attempts"`
	MaxAttempts     int           `db:"max_attempts" json:"max_attempts"`
	ExpiresAt       time.Time     `db:"expires_at" json:"expires_at"`
	ConsumedAt      *time.Time    `db:"consumed_at" json:"consumed_at,omitempty"`
	CreatedAt       time.Time     `db:"created_at" json:"created_at"`
}

type IdentityProviderRecord struct {
	ID                    string    `db:"id" json:"id"`
	Name                  string    `db:"name" json:"name"`
	IssuerURL             string    `db:"issuer_url" json:"issuer_url"`
	AuthURL               string    `db:"auth_url" json:"auth_url"`
	TokenURL              string    `db:"token_url" json:"token_url"`
	UserInfoURL           string    `db:"userinfo_url" json:"userinfo_url"`
	JWKSURL               string    `db:"jwks_url" json:"jwks_url"`
	ClientID              string    `db:"client_id" json:"client_id"`
	EncryptedClientSecret string    `db:"encrypted_client_secret" json:"-"`
	RedirectURL           string    `db:"redirect_url" json:"redirect_url"`
	Scopes                []string  `db:"scopes" json:"scopes"`
	Status                string    `db:"status" json:"status"`
	CreatedAt             time.Time `db:"created_at" json:"created_at"`
	UpdatedAt             time.Time `db:"updated_at" json:"updated_at"`
}

type ExternalIdentity struct {
	ID              string    `db:"id" json:"id"`
	UserID          string    `db:"user_id" json:"user_id"`
	Provider        string    `db:"provider" json:"provider"`
	ProviderSubject string    `db:"provider_subject" json:"provider_subject"`
	Email           string    `db:"email" json:"email"`
	EmailVerified   bool      `db:"email_verified" json:"email_verified"`
	CreatedAt       time.Time `db:"created_at" json:"created_at"`
	UpdatedAt       time.Time `db:"updated_at" json:"updated_at"`
}

type OutboxEvent struct {
	ID          string     `db:"id" json:"id"`
	EventType   string     `db:"event_type" json:"event_type"`
	AggregateID string     `db:"aggregate_id" json:"aggregate_id"`
	Payload     []byte     `db:"payload" json:"payload"`
	Status      string     `db:"status" json:"status"`
	LockedUntil *time.Time `db:"locked_until" json:"locked_until,omitempty"`
	NextRetryAt time.Time  `db:"next_retry_at" json:"next_retry_at"`
	CreatedAt   time.Time  `db:"created_at" json:"created_at"`
	PublishedAt *time.Time `db:"published_at" json:"published_at,omitempty"`
	Attempts    int        `db:"attempts" json:"attempts"`
	LastError   string     `db:"last_error" json:"last_error,omitempty"`
}

// Phase 3: RBAC, Permissions, Groups & Audit Logging

type Permission struct {
	ID          string    `db:"id" json:"id"`
	Name        string    `db:"name" json:"name"`
	Description string    `db:"description" json:"description"`
	Resource    string    `db:"resource" json:"resource"`
	Action      string    `db:"action" json:"action"`
	CreatedAt   time.Time `db:"created_at" json:"created_at"`
}

type Role struct {
	ID                string    `db:"id" json:"id"`
	TenantID          *string   `db:"tenant_id" json:"tenant_id,omitempty"`
	Name              string    `db:"name" json:"name"`
	Description       string    `db:"description" json:"description"`
	ApplicationID     *string   `db:"application_id" json:"application_id,omitempty"`
	IsSystem          bool      `db:"is_system" json:"is_system"`
	Permissions       []string  `json:"permissions,omitempty"`
	DeniedPermissions []string  `json:"denied_permissions,omitempty"`
	CreatedAt         time.Time `db:"created_at" json:"created_at"`
	UpdatedAt         time.Time `db:"updated_at" json:"updated_at"`
}

type RolePermissionGrant struct {
	PermissionID string
	Effect       string // "allow" or "deny"
}

type RoleAssignment struct {
	ID        string     `db:"id" json:"id"`
	UserID    string     `db:"user_id" json:"user_id"`
	RoleID    string     `db:"role_id" json:"role_id"`
	RoleName  string     `db:"role_name" json:"role_name"`
	GrantedBy string     `db:"granted_by" json:"granted_by"`
	ExpiresAt *time.Time `db:"expires_at" json:"expires_at,omitempty"`
	CreatedAt time.Time  `db:"created_at" json:"created_at"`
}

type Group struct {
	ID          string    `db:"id" json:"id"`
	TenantID    string    `db:"tenant_id" json:"tenant_id"`
	Name        string    `db:"name" json:"name"`
	Description string    `db:"description" json:"description"`
	Roles       []string  `json:"roles,omitempty"`
	Members     []string  `json:"members,omitempty"`
	CreatedAt   time.Time `db:"created_at" json:"created_at"`
	UpdatedAt   time.Time `db:"updated_at" json:"updated_at"`
}

type ABACCondition struct {
	All       []ABACCondition `json:"all,omitempty"`
	Any       []ABACCondition `json:"any,omitempty"`
	Not       *ABACCondition  `json:"not,omitempty"`
	Field     string          `json:"field,omitempty"`
	Op        string          `json:"op,omitempty"`
	Value     any             `json:"value,omitempty"`
	ValueFrom string          `json:"value_from,omitempty"`
}

type ABACPolicy struct {
	ID          string        `db:"id" json:"id"`
	TenantID    string        `db:"tenant_id" json:"tenant_id"`
	Name        string        `db:"name" json:"name"`
	Description string        `db:"description" json:"description"`
	Effect      string        `db:"effect" json:"effect"` // "allow" or "deny"
	Permission  string        `db:"permission" json:"permission"`
	Priority    int           `db:"priority" json:"priority"`
	Condition   ABACCondition `json:"condition"`
	Enabled     bool          `db:"enabled" json:"enabled"`
	CreatedAt   time.Time     `db:"created_at" json:"created_at"`
	UpdatedAt   time.Time     `db:"updated_at" json:"updated_at"`
}

type AuditAnchor struct {
	AnchorID      string    `json:"anchor_id"`
	CheckedRows   int       `json:"checked_rows"`
	HeadID        string    `json:"head_id,omitempty"`
	HeadEntryHash string    `json:"head_entry_hash"`
	KeyID         string    `json:"kid"`
	Signature     string    `json:"signature"`
	AnchoredAt    time.Time `json:"anchored_at"`
}

type AuthorizationSummary struct {
	Roles             []string `json:"roles"`
	Permissions       []string `json:"permissions"`
	DeniedPermissions []string `json:"denied_permissions,omitempty"`
	Groups            []string `json:"groups,omitempty"`
}

type AuditLog struct {
	ID         string    `db:"id" json:"id"`
	Actor      string    `db:"actor" json:"actor"`
	ActorType  string    `db:"actor_type" json:"actor_type"`
	Action     string    `db:"action" json:"action"`
	TargetType string    `db:"target_type" json:"target_type"`
	TargetID   string    `db:"target_id" json:"target_id"`
	Details    []byte    `db:"details" json:"details"`
	IPAddress  string    `db:"ip_address" json:"ip_address,omitempty"`
	PrevHash   string    `db:"prev_hash" json:"prev_hash,omitempty"`
	EntryHash  string    `db:"entry_hash" json:"entry_hash,omitempty"`
	CreatedAt  time.Time `db:"created_at" json:"created_at"`
}

type AuditLogFilter struct {
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	From       *time.Time
	To         *time.Time
	Limit      int
}

type AuditChainVerification struct {
	Valid       bool   `json:"valid"`
	CheckedRows int    `json:"checked_rows"`
	BrokenIndex int    `json:"broken_index,omitempty"`
	BrokenID    string `json:"broken_id,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// NormalizeEmail canonicalizes email addresses for case-insensitive uniqueness and lookup.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

type WebAuthnCredential struct {
	ID             string     `db:"id" json:"id"`
	UserID         string     `db:"user_id" json:"user_id"`
	CredentialID   string     `db:"credential_id" json:"credential_id"`
	PublicKeyJSON  []byte     `db:"public_key_cose" json:"-"`
	Algorithm      int        `db:"algorithm" json:"algorithm"`
	SignCount      uint32     `db:"sign_count" json:"sign_count"`
	AAGUID         string     `db:"aaguid" json:"aaguid,omitempty"`
	Transports     []string   `json:"transports,omitempty"`
	BackupEligible bool       `db:"backup_eligible" json:"backup_eligible"`
	BackupState    bool       `db:"backup_state" json:"backup_state"`
	Label          string     `db:"label" json:"label,omitempty"`
	CreatedAt      time.Time  `db:"created_at" json:"created_at"`
	LastUsedAt     *time.Time `db:"last_used_at" json:"last_used_at,omitempty"`
}

type PersonalAccessToken struct {
	ID          string     `db:"id" json:"id"`
	UserID      string     `db:"user_id" json:"user_id"`
	TenantID    string     `db:"tenant_id" json:"tenant_id"`
	Name        string     `db:"name" json:"name"`
	TokenPrefix string     `db:"token_prefix" json:"token_prefix"`
	TokenHash   string     `db:"token_hash" json:"-"`
	Scopes      []string   `json:"scopes"`
	ExpiresAt   time.Time  `db:"expires_at" json:"expires_at"`
	LastUsedAt  *time.Time `db:"last_used_at" json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `db:"revoked_at" json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `db:"created_at" json:"created_at"`
}

type AdminApprovalRequest struct {
	ID          string     `db:"id" json:"id"`
	Action      string     `db:"action" json:"action"`
	TargetID    string     `db:"target_id" json:"target_id"`
	RequestedBy string     `db:"requested_by" json:"requested_by"`
	ApprovedBy  string     `db:"approved_by" json:"approved_by,omitempty"`
	Status      string     `db:"status" json:"status"`
	Reason      string     `db:"reason" json:"reason,omitempty"`
	ExpiresAt   time.Time  `db:"expires_at" json:"expires_at"`
	ApprovedAt  *time.Time `db:"approved_at" json:"approved_at,omitempty"`
	ConsumedAt  *time.Time `db:"consumed_at" json:"consumed_at,omitempty"`
	CreatedAt   time.Time  `db:"created_at" json:"created_at"`
}
