package identity

import (
	"context"
	"time"

	"github.com/org/identity-service/pkg/jwt"
)

// Store defines the transactional persistence contract for Phase 1 & Phase 2 IAM entities.
type Store interface {
	// Health
	Ping(ctx context.Context) error

	// Users & Invites
	CreateUser(ctx context.Context, user User, passwordHash string) (User, error)
	CreateUserWithInvite(ctx context.Context, user User, passwordHash, inviteTokenHash string) (User, error)
	CreateRegistrationInvite(ctx context.Context, invite RegistrationInvite) (RegistrationInvite, error)
	GetUserByID(ctx context.Context, id string) (User, error)
	GetUserByEmail(ctx context.Context, normalizedEmail string) (User, error)
	ListUsers(ctx context.Context, limit, offset int) ([]User, error)
	UpdateUserProfile(ctx context.Context, userID, displayName, givenName, familyName string) (User, error)
	UpdateUserStatus(ctx context.Context, userID string, status UserStatus, reason, changedBy string) error

	// Applications & OAuth Clients
	CreateApplication(ctx context.Context, app Application) (Application, error)
	GetApplicationBySlug(ctx context.Context, slug string) (Application, error)
	GetApplicationByID(ctx context.Context, id string) (Application, error)
	CreateClient(ctx context.Context, client OAuthClient, initialSecret *ClientSecret) (OAuthClient, error)
	GetClientByClientID(ctx context.Context, clientID string) (OAuthClient, error)
	GetClientByUUID(ctx context.Context, id string) (OAuthClient, error)
	ListClients(ctx context.Context) ([]OAuthClient, error)
	UpdateClient(ctx context.Context, client OAuthClient) (OAuthClient, error)
	SetClientStatus(ctx context.Context, clientID, status string) error
	GetActiveClientSecrets(ctx context.Context, clientUUID string) ([]ClientSecret, error)
	ListClientSecrets(ctx context.Context, clientUUID string) ([]ClientSecret, error)
	RotateClientSecret(ctx context.Context, clientUUID string, newSecret ClientSecret, revokePrevious bool) error

	// Sessions
	CreateSession(ctx context.Context, session UserSession) (UserSession, error)
	GetSession(ctx context.Context, sessionID string) (UserSession, error)
	ListUserSessions(ctx context.Context, userID string) ([]UserSession, error)
	TouchSession(ctx context.Context, sessionID string, seenAt time.Time) error
	RevokeSession(ctx context.Context, sessionID, reason string) error
	RevokeUserSessions(ctx context.Context, userID, reason string) error
	RevokeUserClientSessions(ctx context.Context, userID, clientUUID, reason string) error
	UpgradeSessionAMR(ctx context.Context, sessionID string, addAMR []string) error

	// Refresh Tokens & Families (single-transaction atomic rotation + reuse detection)
	CreateRefreshTokenFamilyAndInitialToken(ctx context.Context, family RefreshTokenFamily, token RefreshToken) error
	RotateRefreshTokenAtomic(ctx context.Context, params RotateRefreshParams) (RotateRefreshResult, error)
	RevokeRefreshTokenByHash(ctx context.Context, tokenHash, expectedClientUUID string) error
	RevokeRefreshTokenFamily(ctx context.Context, familyID string, compromised bool) error

	// Token Revocation (JTI blocklist)
	RevokeAccessTokenJTI(ctx context.Context, revoked RevokedToken) error
	IsAccessTokenRevoked(ctx context.Context, jti string) (bool, error)

	// Phase 2: MFA & Recovery Codes
	UpsertPendingMFAMethod(ctx context.Context, method MFAMethod) (MFAMethod, error)
	GetMFAMethod(ctx context.Context, userID, methodType string) (MFAMethod, error)
	ActivateMFAMethodAndSetRecoveryCodes(ctx context.Context, userID, methodType string, step int64, codeHashes []string, outbox *OutboxEvent) error
	UpdateMFALastUsedStep(ctx context.Context, userID, methodType string, step int64) (bool, error)
	DisableMFAMethod(ctx context.Context, userID, methodType string) error
	ReplaceRecoveryCodes(ctx context.Context, userID string, codeHashes []string) error
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string) (bool, error)

	// Phase 2: Challenges, Password Recovery & Email Verification
	CreateChallengeWithOutbox(ctx context.Context, ch AuthChallenge, invalidatePriorForUser bool, outbox *OutboxEvent) (AuthChallenge, error)
	GetChallengeByHash(ctx context.Context, chType ChallengeType, tokenHash string) (AuthChallenge, error)
	IncrementChallengeAttempts(ctx context.Context, id string) (int, error)
	ConsumeChallenge(ctx context.Context, id string) error
	ResetPasswordWithChallenge(ctx context.Context, challengeID, userID, newPasswordHash string, outbox *OutboxEvent) error
	UpdateUserPassword(ctx context.Context, userID, keepSessionID, newPasswordHash string, outbox *OutboxEvent) error
	VerifyEmailWithChallenge(ctx context.Context, challengeID, userID string) error

	// Phase 2: External Social Identities & Providers
	UpsertIdentityProvider(ctx context.Context, p IdentityProviderRecord) error
	GetExternalIdentity(ctx context.Context, provider, subject string) (ExternalIdentity, error)
	ListExternalIdentities(ctx context.Context, userID string) ([]ExternalIdentity, error)
	LinkExternalIdentity(ctx context.Context, ext ExternalIdentity) (ExternalIdentity, error)
	UnlinkExternalIdentity(ctx context.Context, userID, provider string, outbox *OutboxEvent) error
	CreateSocialUser(ctx context.Context, user User, ext ExternalIdentity, outbox *OutboxEvent) (User, error)

	// Phase 2: Transactional Outbox (with lease + exponential backoff + dead-letter)
	InsertOutboxEvent(ctx context.Context, ev OutboxEvent) error
	FetchAndLockOutboxBatch(ctx context.Context, limit int, leaseDuration time.Duration) ([]OutboxEvent, error)
	MarkOutboxPublished(ctx context.Context, id string) error
	MarkOutboxFailed(ctx context.Context, id, errMsg string, maxAttempts int) error
	ListDeadLetterOutbox(ctx context.Context, limit int) ([]OutboxEvent, error)
	RequeueDeadLetterOutbox(ctx context.Context, id string) error

	// Phase 3: RBAC, Permissions, Groups, Client Roles & Audit Logs
	CreatePermission(ctx context.Context, p Permission) (Permission, error)
	GetPermissionByName(ctx context.Context, name string) (Permission, error)
	ListPermissions(ctx context.Context) ([]Permission, error)
	DeletePermission(ctx context.Context, id string) error
	CreateRole(ctx context.Context, r Role, outbox *OutboxEvent) (Role, error)
	GetRoleByName(ctx context.Context, name string) (Role, error)
	GetRoleByID(ctx context.Context, id string) (Role, error)
	ListRoles(ctx context.Context) ([]Role, error)
	UpdateRole(ctx context.Context, roleID, description string, applicationID *string) (Role, error)
	DeleteRole(ctx context.Context, id string) error
	AttachPermissionsToRole(ctx context.Context, roleID string, permissionIDs []string) error
	AttachPermissionGrantsToRole(ctx context.Context, roleID string, grants []RolePermissionGrant) error
	DetachPermissionFromRole(ctx context.Context, roleID, permissionID string) error
	AssignRoleToUser(ctx context.Context, assign RoleAssignment, outbox *OutboxEvent) error
	RevokeRoleFromUser(ctx context.Context, userID, roleID string, outbox *OutboxEvent) error
	AssignRoleToClient(ctx context.Context, clientUUID, roleID, assignedBy string) error
	RevokeRoleFromClient(ctx context.Context, clientUUID, roleID string) error
	CreateGroup(ctx context.Context, g Group, outbox *OutboxEvent) (Group, error)
	GetGroupByID(ctx context.Context, id string) (Group, error)
	GetGroupByName(ctx context.Context, name string) (Group, error)
	ListGroups(ctx context.Context) ([]Group, error)
	UpdateGroup(ctx context.Context, groupID, name, description string) (Group, error)
	DeleteGroup(ctx context.Context, groupID string) error
	AddUserToGroup(ctx context.Context, groupID, userID, addedBy string) error
	RemoveUserFromGroup(ctx context.Context, groupID, userID string) error
	AssignRoleToGroup(ctx context.Context, groupID, roleID, assignedBy string) error
	RevokeRoleFromGroup(ctx context.Context, groupID, roleID string) error
	ListUserIDsByRole(ctx context.Context, roleID string) ([]string, error)
	ListClientIDsByRole(ctx context.Context, roleID string) ([]string, error)
	ListUserIDsByGroup(ctx context.Context, groupID string) ([]string, error)
	ListRoleIDsByPermission(ctx context.Context, permissionID string) ([]string, error)
	ResolveUserAuthorization(ctx context.Context, userID, applicationID string) (AuthorizationSummary, error)
	ResolveClientAuthorization(ctx context.Context, clientUUID string) (AuthorizationSummary, error)
	InsertAuditLog(ctx context.Context, entry AuditLog) error
	ListAuditLogs(ctx context.Context, filter AuditLogFilter) ([]AuditLog, error)
	VerifyAuditLogChain(ctx context.Context) (AuditChainVerification, error)

	// Priority 4: Tenant Isolation & ABAC
	CreateTenant(ctx context.Context, tenant Tenant) (Tenant, error)
	GetTenantByID(ctx context.Context, id string) (Tenant, error)
	GetTenantBySlug(ctx context.Context, slug string) (Tenant, error)
	ListTenants(ctx context.Context) ([]Tenant, error)
	SetUserAttributes(ctx context.Context, userID string, attrs map[string]any) (map[string]any, error)
	GetUserAttributes(ctx context.Context, userID string) (map[string]any, error)
	CreateABACPolicy(ctx context.Context, policy ABACPolicy) (ABACPolicy, error)
	ListABACPolicies(ctx context.Context, tenantID string) ([]ABACPolicy, error)
	DeleteABACPolicy(ctx context.Context, id string) error

	// Authentication Attempts, Public Key Metadata & Maintenance
	RecordAuthAttempt(ctx context.Context, attempt AuthenticationAttempt) error
	UpsertSigningKeyMetadata(ctx context.Context, meta jwt.SigningKeyMetadata) error
	CleanupExpiredRecords(ctx context.Context, attemptRetention time.Duration) error

	// Phase 4 Advanced Security: WebAuthn (FIDO2), Scoped PATs, and Dual Control Approvals
	CreateWebAuthnCredential(ctx context.Context, cred WebAuthnCredential) (WebAuthnCredential, error)
	ListWebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredential, error)
	GetWebAuthnCredentialByCredID(ctx context.Context, credentialID string) (WebAuthnCredential, error)
	UpdateWebAuthnSignCount(ctx context.Context, credentialID string, newCount uint32) error
	DeleteWebAuthnCredential(ctx context.Context, userID, id string) error

	CreatePersonalAccessToken(ctx context.Context, pat PersonalAccessToken) (PersonalAccessToken, error)
	GetPersonalAccessTokenByHash(ctx context.Context, tokenHash string) (PersonalAccessToken, error)
	ListPersonalAccessTokens(ctx context.Context, userID string) ([]PersonalAccessToken, error)
	TouchPersonalAccessToken(ctx context.Context, id string, usedAt time.Time) error
	RevokePersonalAccessToken(ctx context.Context, userID, id string) error

	CreateAdminApprovalRequest(ctx context.Context, req AdminApprovalRequest) (AdminApprovalRequest, error)
	GetAdminApprovalRequest(ctx context.Context, id string) (AdminApprovalRequest, error)
	ListAdminApprovalRequests(ctx context.Context, status string) ([]AdminApprovalRequest, error)
	ApproveAdminApprovalRequest(ctx context.Context, id, approverActor string) (AdminApprovalRequest, error)
	ConsumeAdminApprovalRequest(ctx context.Context, id, action, targetID, executorActor string) (AdminApprovalRequest, error)
}
