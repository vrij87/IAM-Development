package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/org/identity-service/internal/authentication"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/mfa"
	"github.com/org/identity-service/internal/pats"
	"github.com/org/identity-service/internal/rbac"
	"github.com/org/identity-service/internal/recovery"
	"github.com/org/identity-service/internal/sessions"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/internal/users"
	"github.com/org/identity-service/internal/webauthn"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/middleware"
	"github.com/org/identity-service/pkg/observability"
)

type ServerOptions struct {
	TLSEnabled             bool
	AdminTLSEnabled        bool
	RegistrationMode       string
	RegRateLimitMax        int
	RegRateLimitWindow     time.Duration
	InviteTTL              time.Duration
	AdminMaxAttempts       int
	AdminWindow            time.Duration
	AdminSecret            string
	DisableBootstrapSecret bool
	AdminStepUpMaxAge      time.Duration
	RequireDualControl     bool
	CORSAllowedOrigins     []string
	CORSAllowCredentials   bool
	ReadinessCheckRedis    func(ctx context.Context) error
}

type Server struct {
	logger        *slog.Logger
	store         identity.Store
	rateLimiter   cache.RateLimiter
	authSvc       *authentication.Service
	userSvc       *users.Service
	clientSvc     *clients.Service
	sessionSvc    *sessions.Service
	tokenSvc      *tokens.Service
	mfaSvc        *mfa.Service
	recoverySvc   *recovery.Service
	rbacSvc       *rbac.Service
	patSvc        *pats.Service
	webauthnSvc   *webauthn.Service
	keyProvider   jwt.KeyProvider
	proxyResolver *middleware.TrustedProxyResolver
	metrics       *observability.SecurityMetrics
	opts          ServerOptions
	publicMux     *http.ServeMux
	adminMux      *http.ServeMux
}

func NewServer(
	logger *slog.Logger,
	store identity.Store,
	rateLimiter cache.RateLimiter,
	authSvc *authentication.Service,
	userSvc *users.Service,
	clientSvc *clients.Service,
	sessionSvc *sessions.Service,
	tokenSvc *tokens.Service,
	mfaSvc *mfa.Service,
	recoverySvc *recovery.Service,
	keyProvider jwt.KeyProvider,
	proxyResolver *middleware.TrustedProxyResolver,
	opts ServerOptions,
) *Server {
	if proxyResolver == nil {
		proxyResolver, _ = middleware.NewTrustedProxyResolver(nil)
	}
	if opts.RegistrationMode == "" {
		opts.RegistrationMode = config.RegistrationAdminOnly
	}
	if opts.InviteTTL <= 0 {
		opts.InviteTTL = 72 * time.Hour
	}
	var defaultRBAC *rbac.Service
	if store != nil {
		defaultRBAC = rbac.NewService(store, nil, 24*time.Hour)
		if keyProvider != nil {
			defaultRBAC.SetKeyProvider(keyProvider)
		}
	}
	metrics := observability.NewSecurityMetrics()
	if authSvc != nil {
		authSvc.SetSecurityMetrics(metrics)
	}
	if tokenSvc != nil {
		tokenSvc.SetSecurityMetrics(metrics)
	}
	s := &Server{
		logger:        logger,
		store:         store,
		rateLimiter:   rateLimiter,
		authSvc:       authSvc,
		userSvc:       userSvc,
		clientSvc:     clientSvc,
		sessionSvc:    sessionSvc,
		tokenSvc:      tokenSvc,
		mfaSvc:        mfaSvc,
		recoverySvc:   recoverySvc,
		rbacSvc:       defaultRBAC,
		keyProvider:   keyProvider,
		proxyResolver: proxyResolver,
		metrics:       metrics,
		opts:          opts,
		publicMux:     http.NewServeMux(),
		adminMux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// SetRBACService injects an initialized RBAC service (with Redis/Memory revocation cache).
func (s *Server) SetRBACService(rbacSvc *rbac.Service) {
	if rbacSvc != nil {
		if s.keyProvider != nil {
			rbacSvc.SetKeyProvider(s.keyProvider)
		}
		s.rbacSvc = rbacSvc
	}
}

// SetPATService injects the Personal Access Token service for bearer verification and /v1/users/me/tokens management.
func (s *Server) SetPATService(patSvc *pats.Service) {
	s.patSvc = patSvc
}

// SetWebAuthnService injects the FIDO2/Passkey service.
func (s *Server) SetWebAuthnService(waSvc *webauthn.Service) {
	s.webauthnSvc = waSvc
}

// VerifyPAT satisfies middleware.PATVerifier cleanly using the configured PAT service.
func (s *Server) VerifyPAT(ctx context.Context, rawToken string) (jwt.AccessTokenClaims, error) {
	if s.patSvc == nil {
		return jwt.AccessTokenClaims{}, identity.ErrTokenRevoked
	}
	return s.patSvc.VerifyPAT(ctx, rawToken)
}

// ResolveTokenAuthorization satisfies middleware.LiveAuthzResolver using the active RBAC service.
func (s *Server) ResolveTokenAuthorization(ctx context.Context, claims jwt.AccessTokenClaims) (identity.AuthorizationSummary, error) {
	if s.rbacSvc == nil {
		return identity.AuthorizationSummary{}, identity.ErrNotFound
	}
	return s.rbacSvc.ResolveTokenAuthorization(ctx, claims)
}

func (s *Server) Handler() http.Handler {
	return middleware.WithClientIP(
		s.proxyResolver,
		middleware.WithRequestLogging(
			s.logger,
			middleware.WithRequestMetrics(
				"public",
				s.metrics.RecordHTTPRequest,
				middleware.WithSecurityHeaders(
					s.opts.TLSEnabled,
					middleware.WithCORS(s.opts.CORSAllowedOrigins, s.opts.CORSAllowCredentials, s.publicMux),
				),
			),
		),
	)
}

func (s *Server) AdminHandler() http.Handler {
	return middleware.WithClientIP(
		s.proxyResolver,
		middleware.WithRequestLogging(s.logger, middleware.WithRequestMetrics("admin", s.metrics.RecordHTTPRequest, middleware.WithSecurityHeaders(s.opts.AdminTLSEnabled, s.adminMux))),
	)
}

func (s *Server) registerRoutes() {
	// Health, Readiness, JWKS & OIDC Discovery
	s.publicMux.HandleFunc("GET /healthz", s.handleHealth)
	s.publicMux.HandleFunc("GET /readyz", s.handleReady)
	s.publicMux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	s.publicMux.HandleFunc("GET /.well-known/openid-configuration", s.handleOIDCDiscovery)
	s.publicMux.HandleFunc("GET /authorize", s.handleBrowserAuthorizeGet)
	s.publicMux.HandleFunc("POST /authorize", s.handleBrowserAuthorizePost)

	// Public Authentication & Token Endpoints
	s.publicMux.HandleFunc("POST /v1/auth/register", s.handleRegister)
	s.publicMux.HandleFunc("POST /v1/auth/login", s.handleLogin)
	s.publicMux.HandleFunc("POST /v1/auth/refresh", s.handleRefresh)
	s.publicMux.HandleFunc("POST /v1/auth/mfa/verify", s.handleMFAVerify)
	s.publicMux.HandleFunc("POST /v1/auth/webauthn/login/start", s.handleWebAuthnLoginStart)
	s.publicMux.HandleFunc("POST /v1/auth/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	s.publicMux.HandleFunc("POST /v1/auth/password/forgot", s.handleForgotPassword)
	s.publicMux.HandleFunc("POST /v1/auth/password/reset", s.handleResetPassword)
	s.publicMux.HandleFunc("POST /v1/auth/email/verify/confirm", s.handleConfirmEmailVerify)
	s.publicMux.HandleFunc("GET /v1/auth/social/{provider}", s.handleSocialStart)
	s.publicMux.HandleFunc("GET /v1/auth/social/{provider}/callback", s.handleSocialCallback)
	s.publicMux.HandleFunc("POST /v1/auth/social/exchange", s.handleSocialExchange)

	s.publicMux.HandleFunc("POST /v1/token/client-credentials", s.handleClientCredentials)
	s.publicMux.HandleFunc("POST /v1/token/introspect", s.handleIntrospect)
	s.publicMux.HandleFunc("POST /v1/token/revoke", s.handleRevoke)
	s.publicMux.HandleFunc("POST /v1/oauth/token", s.handleOAuthToken)

	// Authenticated User, MFA Enrollment & Logout Endpoints (rejects M2M client_credentials and PAT tokens)
	userWrap := func(h http.HandlerFunc) http.Handler {
		return middleware.RequireUserBearerAuth(s.tokenSvc, h)
	}
	bearerWrap := func(h http.HandlerFunc) http.Handler {
		return middleware.RequireBearerOrPATAuth(s.tokenSvc, s, h)
	}
	s.publicMux.Handle("POST /v1/authz/check", bearerWrap(s.handleAuthzCheck))
	s.publicMux.Handle("GET /userinfo", userWrap(s.handleUserInfo))
	s.publicMux.Handle("POST /userinfo", userWrap(s.handleUserInfo))
	s.publicMux.Handle("POST /v1/oauth/authorize", userWrap(s.handleOAuthAuthorize))
	s.publicMux.Handle("POST /v1/auth/step-up", userWrap(s.handleStepUpReauth))
	s.publicMux.Handle("POST /v1/auth/webauthn/register/start", userWrap(s.handleWebAuthnRegisterStart))
	s.publicMux.Handle("POST /v1/auth/webauthn/register/finish", userWrap(s.handleWebAuthnRegisterFinish))
	s.publicMux.Handle("POST /v1/auth/logout", userWrap(s.handleLogout))
	s.publicMux.Handle("POST /v1/auth/logout-all", userWrap(s.handleLogoutAll))
	s.publicMux.Handle("POST /v1/auth/mfa/enroll", userWrap(s.handleMFAEnroll))
	s.publicMux.Handle("POST /v1/auth/mfa/confirm", userWrap(s.handleMFAConfirm))
	s.publicMux.Handle("POST /v1/auth/mfa/recovery-codes/regenerate", userWrap(s.handleMFARegenerateRecovery))
	s.publicMux.Handle("POST /v1/auth/mfa/disable", userWrap(s.handleMFADisable))
	s.publicMux.Handle("POST /v1/auth/email/verify/request", userWrap(s.handleRequestEmailVerify))

	s.publicMux.Handle("GET /v1/users/me", userWrap(s.handleGetMe))
	s.publicMux.Handle("PATCH /v1/users/me", userWrap(s.handleUpdateMe))
	s.publicMux.Handle("POST /v1/users/me/password", userWrap(s.handleChangeMyPassword))
	s.publicMux.Handle("POST /v1/users/me/tokens", userWrap(s.handleCreateMyPAT))
	s.publicMux.Handle("GET /v1/users/me/tokens", userWrap(s.handleListMyPATs))
	s.publicMux.Handle("DELETE /v1/users/me/tokens/{id}", userWrap(s.handleRevokeMyPAT))
	s.publicMux.Handle("GET /v1/users/me/passkeys", userWrap(s.handleListMyPasskeys))
	s.publicMux.Handle("DELETE /v1/users/me/passkeys/{id}", userWrap(s.handleDeleteMyPasskey))
	s.publicMux.Handle("GET /v1/users/me/authorization", userWrap(s.handleGetMyAuthorization))
	s.publicMux.Handle("GET /v1/users/me/sessions", userWrap(s.handleListMySessions))
	s.publicMux.Handle("DELETE /v1/users/me/sessions/{id}", userWrap(s.handleDeleteMySession))
	s.publicMux.Handle("GET /v1/users/me/identities", userWrap(s.handleListMyIdentities))
	s.publicMux.Handle("GET /v1/users/me/identities/{provider}/link/start", userWrap(s.handleStartLinkMyIdentity))
	s.publicMux.Handle("POST /v1/users/me/identities/{provider}/link", userWrap(s.handleLinkMyIdentity))
	s.publicMux.Handle("DELETE /v1/users/me/identities/{provider}", userWrap(s.handleUnlinkMyIdentity))

	// Internal Administration Endpoints (RBAC JWT or Bootstrap X-Admin-Secret)
	bootstrapSecret := s.opts.AdminSecret
	if s.opts.DisableBootstrapSecret {
		bootstrapSecret = ""
	}
	adminPermWrap := func(requiredPerm string, h http.HandlerFunc) http.Handler {
		return middleware.RequireAdminRBAC(s.tokenSvc, s, requiredPerm, bootstrapSecret, s.rateLimiter, s.opts.AdminMaxAttempts, s.opts.AdminWindow, h)
	}
	s.adminMux.Handle("POST /v1/admin/clients", adminPermWrap("iam:clients:write", s.handleCreateClient))
	s.adminMux.Handle("GET /v1/admin/clients", adminPermWrap("iam:clients:read", s.handleListClients))
	s.adminMux.Handle("PATCH /v1/admin/clients/{id}", adminPermWrap("iam:clients:write", s.handleUpdateClient))
	s.adminMux.Handle("POST /v1/admin/clients/{id}/secrets/rotate", adminPermWrap("iam:clients:write", s.handleRotateClientSecret))
	s.adminMux.Handle("GET /v1/admin/clients/{id}/secrets", adminPermWrap("iam:clients:read", s.handleListClientSecrets))
	s.adminMux.Handle("POST /v1/admin/clients/{id}/disable", adminPermWrap("iam:clients:write", s.requireSensitiveAdminGuard(
		"client.disable",
		func(r *http.Request) string { return r.PathValue("id") },
		nil,
		s.handleDisableClient,
	)))
	s.adminMux.Handle("POST /v1/admin/clients/{id}/enable", adminPermWrap("iam:clients:write", s.handleEnableClient))
	s.adminMux.Handle("POST /v1/admin/clients/{id}/roles", adminPermWrap("iam:roles:write", s.handleAdminAssignClientRole))
	s.adminMux.Handle("DELETE /v1/admin/clients/{id}/roles/{role}", adminPermWrap("iam:roles:write", s.handleAdminRevokeClientRole))
	s.adminMux.Handle("GET /v1/admin/clients/{id}/authorization", adminPermWrap("iam:clients:read", s.handleAdminGetClientAuthorization))

	s.adminMux.Handle("POST /v1/admin/users", adminPermWrap("iam:users:write", s.handleAdminCreateUser))
	s.adminMux.Handle("POST /v1/admin/invites", adminPermWrap("iam:users:write", s.handleAdminCreateInvite))
	s.adminMux.Handle("GET /v1/admin/users", adminPermWrap("iam:users:read", s.handleListUsers))
	s.adminMux.Handle("POST /v1/admin/users/{id}/revoke-sessions", adminPermWrap("iam:users:write", s.handleAdminRevokeUserSessions))
	s.adminMux.Handle("POST /v1/admin/users/{id}/status", adminPermWrap("iam:users:write", s.handleAdminUpdateUserStatus))
	s.adminMux.Handle("POST /v1/admin/users/{id}/mfa/reset", adminPermWrap("iam:users:write", s.handleAdminResetUserMFA))
	s.adminMux.Handle("POST /v1/admin/users/{id}/roles", adminPermWrap("iam:roles:write", s.handleAdminAssignUserRole))
	s.adminMux.Handle("DELETE /v1/admin/users/{id}/roles/{role}", adminPermWrap("iam:roles:write", s.requireSensitiveAdminGuard(
		"user.super_role_revoke",
		func(r *http.Request) string { return r.PathValue("id") + ":" + r.PathValue("role") },
		func(r *http.Request) bool {
			role := r.PathValue("role")
			return role == "org:admin" || role == "iam:admin"
		},
		s.handleAdminRevokeUserRole,
	)))
	s.adminMux.Handle("GET /v1/admin/users/{id}/authorization", adminPermWrap("iam:users:read", s.handleAdminGetUserAuthorization))

	s.adminMux.Handle("POST /v1/admin/permissions", adminPermWrap("iam:roles:write", s.handleAdminCreatePermission))
	s.adminMux.Handle("GET /v1/admin/permissions", adminPermWrap("iam:roles:read", s.handleAdminListPermissions))
	s.adminMux.Handle("DELETE /v1/admin/permissions/{permission}", adminPermWrap("iam:roles:write", s.handleAdminDeletePermission))

	s.adminMux.Handle("POST /v1/admin/roles", adminPermWrap("iam:roles:write", s.handleAdminCreateRole))
	s.adminMux.Handle("GET /v1/admin/roles", adminPermWrap("iam:roles:read", s.handleAdminListRoles))
	s.adminMux.Handle("GET /v1/admin/roles/{id}", adminPermWrap("iam:roles:read", s.handleAdminGetRole))
	s.adminMux.Handle("PATCH /v1/admin/roles/{id}", adminPermWrap("iam:roles:write", s.handleAdminUpdateRole))
	s.adminMux.Handle("DELETE /v1/admin/roles/{id}", adminPermWrap("iam:roles:write", s.handleAdminDeleteRole))
	s.adminMux.Handle("POST /v1/admin/roles/{id}/permissions", adminPermWrap("iam:roles:write", s.handleAdminAttachRolePermissions))
	s.adminMux.Handle("DELETE /v1/admin/roles/{id}/permissions/{permission}", adminPermWrap("iam:roles:write", s.handleAdminDetachRolePermission))

	s.adminMux.Handle("POST /v1/admin/groups", adminPermWrap("iam:roles:write", s.handleAdminCreateGroup))
	s.adminMux.Handle("GET /v1/admin/groups", adminPermWrap("iam:roles:read", s.handleAdminListGroups))
	s.adminMux.Handle("GET /v1/admin/groups/{id}", adminPermWrap("iam:roles:read", s.handleAdminGetGroup))
	s.adminMux.Handle("PATCH /v1/admin/groups/{id}", adminPermWrap("iam:roles:write", s.handleAdminUpdateGroup))
	s.adminMux.Handle("DELETE /v1/admin/groups/{id}", adminPermWrap("iam:roles:write", s.handleAdminDeleteGroup))
	s.adminMux.Handle("POST /v1/admin/groups/{id}/members", adminPermWrap("iam:roles:write", s.handleAdminAddGroupMember))
	s.adminMux.Handle("DELETE /v1/admin/groups/{id}/members/{user_id}", adminPermWrap("iam:roles:write", s.handleAdminRemoveGroupMember))
	s.adminMux.Handle("POST /v1/admin/groups/{id}/roles", adminPermWrap("iam:roles:write", s.handleAdminAssignGroupRole))
	s.adminMux.Handle("DELETE /v1/admin/groups/{id}/roles/{role}", adminPermWrap("iam:roles:write", s.handleAdminRevokeGroupRole))

	s.adminMux.Handle("POST /v1/admin/tenants", adminPermWrap("iam:admin", s.handleAdminCreateTenant))
	s.adminMux.Handle("GET /v1/admin/tenants", adminPermWrap("iam:roles:read", s.handleAdminListTenants))

	s.adminMux.Handle("PUT /v1/admin/users/{id}/attributes", adminPermWrap("iam:users:write", s.handleAdminSetUserAttributes))
	s.adminMux.Handle("GET /v1/admin/users/{id}/attributes", adminPermWrap("iam:users:read", s.handleAdminGetUserAttributes))

	s.adminMux.Handle("POST /v1/admin/policies", adminPermWrap("iam:roles:write", s.handleAdminCreatePolicy))
	s.adminMux.Handle("GET /v1/admin/policies", adminPermWrap("iam:roles:read", s.handleAdminListPolicies))
	s.adminMux.Handle("DELETE /v1/admin/policies/{id}", adminPermWrap("iam:roles:write", s.handleAdminDeletePolicy))

	s.adminMux.Handle("GET /v1/admin/audit-logs", adminPermWrap("iam:audit:read", s.handleAdminListAuditLogs))
	s.adminMux.Handle("GET /v1/admin/audit-logs/verify", adminPermWrap("iam:audit:read", s.handleAdminVerifyAuditLogs))
	s.adminMux.Handle("POST /v1/admin/audit-logs/anchor", adminPermWrap("iam:audit:read", s.handleAdminAnchorAuditLogs))

	s.adminMux.Handle("GET /v1/admin/keys", adminPermWrap("iam:admin", s.handleListKeys))
	s.adminMux.Handle("POST /v1/admin/keys/rotate", adminPermWrap("iam:keys:write", s.requireSensitiveAdminGuard(
		"key.rotate",
		func(_ *http.Request) string { return "global" },
		nil,
		s.handleRotateSigningKey,
	)))

	s.adminMux.Handle("POST /v1/admin/approvals", adminPermWrap("iam:admin", s.handleAdminCreateApproval))
	s.adminMux.Handle("GET /v1/admin/approvals", adminPermWrap("iam:audit:read", s.handleAdminListApprovals))
	s.adminMux.Handle("POST /v1/admin/approvals/{id}/approve", adminPermWrap("iam:admin", s.handleAdminApproveApproval))

	s.adminMux.Handle("GET /v1/admin/outbox/dead-letter", adminPermWrap("iam:admin", s.handleAdminListDeadLetterOutbox))
	s.adminMux.Handle("POST /v1/admin/outbox/{id}/requeue", adminPermWrap("iam:outbox:write", s.handleAdminRequeueOutbox))
	s.adminMux.Handle("GET /metrics", adminPermWrap("iam:audit:read", s.handleMetrics))
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := s.store.Ping(ctx); err != nil {
		s.logger.Error("readiness_check_failed", "component", "store", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	if s.opts.ReadinessCheckRedis != nil {
		if err := s.opts.ReadinessCheckRedis(ctx); err != nil {
			s.logger.Error("readiness_check_failed", "component", "redis", "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.keyProvider.JWKS())
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.opts.RegistrationMode == config.RegistrationAdminOnly {
		writeError(w, http.StatusForbidden, "registration_disabled", "self-registration is disabled; contact an administrator")
		return
	}

	if s.rateLimiter != nil && s.opts.RegRateLimitMax > 0 {
		ip := middleware.ExtractClientIP(r)
		if allowed, _, err := s.rateLimiter.Allow(r.Context(), "reg:ip:"+ip, s.opts.RegRateLimitMax, s.opts.RegRateLimitWindow); err == nil && !allowed {
			writeError(w, http.StatusTooManyRequests, "rate_limited", identity.ErrRateLimited.Error())
			return
		}
	}

	var req struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		GivenName   string `json:"given_name"`
		FamilyName  string `json:"family_name"`
		InviteToken string `json:"invite_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	in := users.RegisterInput{
		Email:       req.Email,
		Password:    req.Password,
		DisplayName: req.DisplayName,
		GivenName:   req.GivenName,
		FamilyName:  req.FamilyName,
		InviteToken: req.InviteToken,
	}

	var (
		u   identity.User
		err error
	)
	if s.opts.RegistrationMode == config.RegistrationInvite {
		u, err = s.userSvc.RegisterWithInvite(r.Context(), in)
	} else {
		u, err = s.userSvc.Register(r.Context(), in)
	}
	if err != nil {
		if s.opts.RegistrationMode == config.RegistrationOpen && errors.Is(err, identity.ErrAlreadyExists) {
			writeJSON(w, http.StatusAccepted, map[string]string{
				"status":  "accepted",
				"message": "registration request processed",
			})
			return
		}
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		GivenName   string `json:"given_name"`
		FamilyName  string `json:"family_name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	tenantID := s.resolveRequestedTenant(r, req.TenantID)
	if !s.callerCanAccessTenant(r, tenantID) {
		writeError(w, http.StatusForbidden, "forbidden", "cross-tenant user provisioning denied")
		return
	}
	u, err := s.userSvc.Register(r.Context(), users.RegisterInput{
		TenantID:    tenantID,
		Email:       req.Email,
		Password:    req.Password,
		DisplayName: req.DisplayName,
		GivenName:   req.GivenName,
		FamilyName:  req.FamilyName,
	})
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "user.created", "user", u.ID, map[string]any{"email": u.Email})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleAdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	actor := middleware.AdminActorFromRequest(r)
	token, inv, err := s.userSvc.CreateInvite(r.Context(), req.Email, actor, s.opts.InviteTTL)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "invite.created", "invite", inv.ID, map[string]any{"email": inv.NormalizedEmail})
	writeJSON(w, http.StatusCreated, map[string]any{
		"invite_token": token,
		"invite":       inv,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID     string   `json:"client_id"`
		ClientSecret string   `json:"client_secret"`
		Email        string   `json:"email"`
		Password     string   `json:"password"`
		Scope        string   `json:"scope"`
		Scopes       []string `json:"scopes"`
		DeviceLabel  string   `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	scopes := normalizeScopes(req.Scope, req.Scopes)
	dpopJKT, ok := s.extractDPoPJKT(w, r)
	if !ok {
		return
	}

	res, err := s.authSvc.LoginWithPassword(r.Context(), authentication.LoginInput{
		ClientID:     cid,
		ClientSecret: csec,
		AuthMethod:   authMethod,
		Email:        req.Email,
		Password:     req.Password,
		Scopes:       scopes,
		DPoPJKT:      dpopJKT,
		IPAddress:    middleware.ExtractClientIP(r),
		UserAgent:    r.UserAgent(),
		DeviceLabel:  req.DeviceLabel,
	})
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID          string `json:"client_id"`
		ClientSecret      string `json:"client_secret"`
		MFAChallengeToken string `json:"mfa_challenge_token"`
		Code              string `json:"code"`
		DeviceLabel       string `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	client, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	dpopJKT, ok := s.extractDPoPJKT(w, r)
	if !ok {
		return
	}
	res, err := s.authSvc.VerifyMFAChallengeWithDPoP(r.Context(), client, req.MFAChallengeToken, req.Code, dpopJKT, middleware.ExtractClientIP(r), r.UserAgent(), req.DeviceLabel)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	if s.rateLimiter != nil {
		if ok, _, err := s.rateLimiter.Allow(r.Context(), "mfa_enroll:user:"+claims.Subject, 10, 15*time.Minute); err == nil && !ok {
			s.mapDomainError(w, r, identity.ErrRateLimited)
			return
		}
	}
	user, err := s.userSvc.GetByID(r.Context(), claims.Subject)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	res, err := s.mfaSvc.EnrollTOTP(r.Context(), user, req.Label)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	codes, err := s.mfaSvc.ConfirmTOTP(r.Context(), claims.Subject, claims.SessionID, req.Code)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mfa_enabled":    true,
		"recovery_codes": codes,
	})
}

func (s *Server) handleMFARegenerateRecovery(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	codes, err := s.mfaSvc.RegenerateRecoveryCodes(r.Context(), claims.Subject, req.Code)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": codes,
	})
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.mfaSvc.DisableTOTP(r.Context(), claims.Subject, req.Code); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"mfa_enabled": false})
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	_, err := s.recoverySvc.RequestPasswordReset(r.Context(), req.Email, middleware.ExtractClientIP(r), r.UserAgent())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	// Never return reset token or reveal whether email exists.
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":  "accepted",
		"message": "if the account exists, password recovery instructions have been queued",
	})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ResetToken  string `json:"reset_token"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.recoverySvc.ResetPassword(r.Context(), req.ResetToken, req.NewPassword); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"password_reset": true})
}

func (s *Server) handleRequestEmailVerify(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	_, err := s.recoverySvc.RequestEmailVerification(r.Context(), claims.Subject, middleware.ExtractClientIP(r), r.UserAgent())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":  "accepted",
		"message": "email verification request queued",
	})
}

func (s *Server) handleConfirmEmailVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VerifyToken string `json:"verify_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.recoverySvc.ConfirmEmailVerification(r.Context(), req.VerifyToken); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"email_verified": true})
}

func (s *Server) handleSocialStart(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	clientID := r.URL.Query().Get("client_id")
	redirectURI := r.URL.Query().Get("redirect_uri")
	responseMode := r.URL.Query().Get("response_mode")
	scopes := normalizeScopes(r.URL.Query().Get("scope"), nil)

	authURL, state, err := s.authSvc.InitiateSocialLogin(r.Context(), provider, clientID, redirectURI, responseMode, scopes, middleware.ExtractClientIP(r), r.UserAgent())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	if r.URL.Query().Get("redirect") == "true" {
		http.Redirect(w, r, authURL, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"authorization_url": authURL,
		"state":             state,
	})
}

func (s *Server) handleSocialCallback(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	res, err := s.authSvc.CompleteSocialLogin(r.Context(), provider, state, code, middleware.ExtractClientIP(r), r.UserAgent(), r.URL.Query().Get("device_label"))
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	if res.RedirectTo != "" {
		http.Redirect(w, r, res.RedirectTo, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSocialExchange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		Code         string `json:"code"`
		RedirectURI  string `json:"redirect_uri"`
		DeviceLabel  string `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	client, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	res, err := s.authSvc.ExchangeSocialCode(r.Context(), client, req.Code, req.RedirectURI, middleware.ExtractClientIP(r), r.UserAgent(), req.DeviceLabel)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListMyIdentities(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	list, err := s.authSvc.ListExternalIdentities(r.Context(), claims.Subject)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"identities": list})
}

func (s *Server) handleStartLinkMyIdentity(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	provider := r.PathValue("provider")
	currentPW := r.Header.Get("X-Step-Up-Password")
	if currentPW == "" {
		currentPW = r.URL.Query().Get("current_password")
	}
	mfaCode := r.Header.Get("X-Step-Up-MFA")
	if mfaCode == "" {
		mfaCode = r.URL.Query().Get("mfa_code")
	}
	authURL, state, err := s.authSvc.InitiateSocialLink(r.Context(), claims, provider, currentPW, mfaCode, middleware.ExtractClientIP(r), r.UserAgent())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"authorization_url": authURL,
		"state":             state,
	})
}

func (s *Server) handleLinkMyIdentity(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	provider := r.PathValue("provider")
	var req struct {
		State           string `json:"state"`
		Code            string `json:"code"`
		CurrentPassword string `json:"current_password"`
		MFACode         string `json:"mfa_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	ext, err := s.authSvc.CompleteSocialLink(r.Context(), claims, provider, req.State, req.Code, req.CurrentPassword, req.MFACode)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, ext)
}

func (s *Server) handleUnlinkMyIdentity(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	provider := r.PathValue("provider")
	var req struct {
		CurrentPassword string `json:"current_password"`
		MFACode         string `json:"mfa_code"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.authSvc.UnlinkExternalIdentity(r.Context(), claims, provider, req.CurrentPassword, req.MFACode); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"unlinked": true})
}

func (s *Server) handleAdminResetUserMFA(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	actor := middleware.AdminActorFromRequest(r)
	if err := s.mfaSvc.AdminResetMFA(r.Context(), userID, actor); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "user.mfa_reset", "user", userID, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"mfa_reset": true})
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	client, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	dpopJKT, ok := s.extractDPoPJKT(w, r)
	if !ok {
		return
	}
	pair, err := s.tokenSvc.RefreshWithDPoP(r.Context(), client, req.RefreshToken, dpopJKT)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

func (s *Server) handleClientCredentials(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID     string   `json:"client_id"`
		ClientSecret string   `json:"client_secret"`
		Scope        string   `json:"scope"`
		Scopes       []string `json:"scopes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	client, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	dpopJKT, ok := s.extractDPoPJKT(w, r)
	if !ok {
		return
	}
	pair, err := s.tokenSvc.IssueClientCredentialsWithDPoP(r.Context(), client, normalizeScopes(req.Scope, req.Scopes), dpopJKT)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token         string `json:"token"`
		TokenTypeHint string `json:"token_type_hint"`
		ClientID      string `json:"client_id"`
		ClientSecret  string `json:"client_secret"`
	}
	if err := decodeFormOrJSON(w, r, &req, func(vals url.Values) {
		req.Token = vals.Get("token")
		req.TokenTypeHint = vals.Get("token_type_hint")
		req.ClientID = vals.Get("client_id")
		req.ClientSecret = vals.Get("client_secret")
	}); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	callerClient, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	res := s.tokenSvc.IntrospectForClient(r.Context(), callerClient, req.Token)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		ClientID            string   `json:"client_id"`
		RedirectURI         string   `json:"redirect_uri"`
		Scope               string   `json:"scope"`
		Scopes              []string `json:"scopes"`
		State               string   `json:"state"`
		Nonce               string   `json:"nonce"`
		CodeChallenge       string   `json:"code_challenge"`
		CodeChallengeMethod string   `json:"code_challenge_method"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	code, err := s.authSvc.AuthorizeWithPKCE(
		r.Context(),
		claims,
		req.ClientID,
		req.RedirectURI,
		normalizeScopes(req.Scope, req.Scopes),
		req.CodeChallenge,
		req.CodeChallengeMethod,
		req.Nonce,
		middleware.ExtractClientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"code":         code,
		"state":        req.State,
		"redirect_uri": req.RedirectURI,
	})
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GrantType    string   `json:"grant_type"`
		ClientID     string   `json:"client_id"`
		ClientSecret string   `json:"client_secret"`
		Code         string   `json:"code"`
		RedirectURI  string   `json:"redirect_uri"`
		CodeVerifier string   `json:"code_verifier"`
		RefreshToken string   `json:"refresh_token"`
		Scope        string   `json:"scope"`
		Scopes       []string `json:"scopes"`
		DeviceLabel  string   `json:"device_label"`
	}

	if err := decodeFormOrJSON(w, r, &req, func(vals url.Values) {
		req.GrantType = vals.Get("grant_type")
		req.ClientID = vals.Get("client_id")
		req.ClientSecret = vals.Get("client_secret")
		req.Code = vals.Get("code")
		req.RedirectURI = vals.Get("redirect_uri")
		req.CodeVerifier = vals.Get("code_verifier")
		req.RefreshToken = vals.Get("refresh_token")
		req.Scope = vals.Get("scope")
		req.DeviceLabel = vals.Get("device_label")
	}); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	client, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	dpopJKT, ok := s.extractDPoPJKT(w, r)
	if !ok {
		return
	}

	switch req.GrantType {
	case "authorization_code":
		res, err := s.authSvc.ExchangeAuthorizationCodeWithDPoP(
			r.Context(), client, req.Code, req.RedirectURI, req.CodeVerifier,
			dpopJKT, middleware.ExtractClientIP(r), r.UserAgent(), req.DeviceLabel,
		)
		if err != nil {
			s.mapDomainError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, res.Tokens)
	case "refresh_token":
		pair, err := s.tokenSvc.RefreshWithDPoP(r.Context(), client, req.RefreshToken, dpopJKT)
		if err != nil {
			s.mapDomainError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, pair)
	case "client_credentials":
		pair, err := s.tokenSvc.IssueClientCredentialsWithDPoP(r.Context(), client, normalizeScopes(req.Scope, req.Scopes), dpopJKT)
		if err != nil {
			s.mapDomainError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, pair)
	default:
		writeError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code, refresh_token, or client_credentials")
	}
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token         string `json:"token"`
		TokenTypeHint string `json:"token_type_hint"`
		ClientID      string `json:"client_id"`
		ClientSecret  string `json:"client_secret"`
	}
	if err := decodeFormOrJSON(w, r, &req, func(vals url.Values) {
		req.Token = vals.Get("token")
		req.TokenTypeHint = vals.Get("token_type_hint")
		req.ClientID = vals.Get("client_id")
		req.ClientSecret = vals.Get("client_secret")
	}); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cid, csec, authMethod, err := extractClientAuth(r, req.ClientID, req.ClientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	client, err := s.clientSvc.AuthenticateClient(r.Context(), cid, csec, authMethod)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	if err := s.tokenSvc.RevokeForClient(r.Context(), client, req.Token, req.TokenTypeHint, "client_revocation"); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	rawToken := middleware.RawTokenFromContext(r.Context())
	if err := s.authSvc.Logout(r.Context(), claims.SessionID, rawToken); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"logged_out": true})
}

func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	rawToken := middleware.RawTokenFromContext(r.Context())
	if err := s.authSvc.LogoutAll(r.Context(), claims.Subject, rawToken); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"logged_out_all": true})
}

func (s *Server) handleGetMe(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	u, err := s.userSvc.GetByID(r.Context(), claims.Subject)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	var req struct {
		DisplayName string `json:"display_name"`
		GivenName   string `json:"given_name"`
		FamilyName  string `json:"family_name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	u, err := s.userSvc.UpdateProfile(r.Context(), claims.Subject, req.DisplayName, req.GivenName, req.FamilyName)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleListMySessions(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	list, err := s.sessionSvc.ListForUser(r.Context(), claims.Subject)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": list})
}

func (s *Server) handleDeleteMySession(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	sessionID := r.PathValue("id")
	if err := s.sessionSvc.RevokeOwnedSession(r.Context(), claims.Subject, sessionID, "user_revoked_session"); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID               string   `json:"tenant_id"`
		ApplicationSlug        string   `json:"application_slug"`
		ApplicationName        string   `json:"application_name"`
		ClientID               string   `json:"client_id"`
		Name                   string   `json:"name"`
		ClientType             string   `json:"client_type"`
		AuthMethod             string   `json:"auth_method"`
		AllowedGrantTypes      []string `json:"allowed_grant_types"`
		AllowedScopes          []string `json:"allowed_scopes"`
		DefaultScopes          []string `json:"default_scopes"`
		AllowedAudiences       []string `json:"allowed_audiences"`
		RedirectURIs           []string `json:"redirect_uris"`
		AccessTokenTTLSeconds  int      `json:"access_token_ttl_seconds"`
		RefreshTokenTTLSeconds int      `json:"refresh_token_ttl_seconds"`
		RateLimitPerMin        int      `json:"rate_limit_per_min"`
		RequireMFA             bool     `json:"require_mfa"`
		RequireVerifiedEmail   bool     `json:"require_verified_email"`
		RequireDPoP            bool     `json:"require_dpop"`
		AllowRefreshRotation   *bool    `json:"allow_refresh_rotation"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	tenantID := s.resolveRequestedTenant(r, req.TenantID)
	if !s.callerCanAccessTenant(r, tenantID) {
		writeError(w, http.StatusForbidden, "forbidden", "cross-tenant client provisioning denied")
		return
	}
	res, err := s.clientSvc.RegisterClient(r.Context(), clients.RegisterClientInput{
		TenantID:               tenantID,
		ApplicationSlug:        req.ApplicationSlug,
		ApplicationName:        req.ApplicationName,
		ClientID:               req.ClientID,
		Name:                   req.Name,
		ClientType:             identity.ClientType(req.ClientType),
		AuthMethod:             req.AuthMethod,
		AllowedGrantTypes:      req.AllowedGrantTypes,
		AllowedScopes:          req.AllowedScopes,
		DefaultScopes:          req.DefaultScopes,
		AllowedAudiences:       req.AllowedAudiences,
		RedirectURIs:           req.RedirectURIs,
		AccessTokenTTLSeconds:  req.AccessTokenTTLSeconds,
		RefreshTokenTTLSeconds: req.RefreshTokenTTLSeconds,
		RateLimitPerMin:        req.RateLimitPerMin,
		RequireMFA:             req.RequireMFA,
		RequireVerifiedEmail:   req.RequireVerifiedEmail,
		RequireDPoP:            req.RequireDPoP,
		AllowRefreshRotation:   req.AllowRefreshRotation,
	})
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "client.created", "client", res.Client.ID, map[string]any{"client_id": res.Client.ClientID})
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	list, err := s.clientSvc.ListClients(r.Context())
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": list})
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("id")
	existing, err := s.clientSvc.GetClient(r.Context(), clientID)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	var req struct {
		Name                   *string  `json:"name"`
		AuthMethod             *string  `json:"auth_method"`
		AllowedGrantTypes      []string `json:"allowed_grant_types"`
		AllowedScopes          []string `json:"allowed_scopes"`
		DefaultScopes          []string `json:"default_scopes"`
		AllowedAudiences       []string `json:"allowed_audiences"`
		RedirectURIs           []string `json:"redirect_uris"`
		AccessTokenTTLSeconds  *int     `json:"access_token_ttl_seconds"`
		RefreshTokenTTLSeconds *int     `json:"refresh_token_ttl_seconds"`
		RateLimitPerMin        *int     `json:"rate_limit_per_min"`
		RequireMFA             *bool    `json:"require_mfa"`
		RequireVerifiedEmail   *bool    `json:"require_verified_email"`
		RequireDPoP            *bool    `json:"require_dpop"`
		AllowRefreshRotation   *bool    `json:"allow_refresh_rotation"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.AuthMethod != nil {
		existing.AuthMethod = *req.AuthMethod
	}
	if req.AllowedGrantTypes != nil {
		existing.AllowedGrantTypes = req.AllowedGrantTypes
	}
	if req.AllowedScopes != nil {
		existing.AllowedScopes = req.AllowedScopes
	}
	if req.DefaultScopes != nil {
		existing.DefaultScopes = req.DefaultScopes
	}
	if req.AllowedAudiences != nil {
		existing.AllowedAudiences = req.AllowedAudiences
	}
	if req.RedirectURIs != nil {
		existing.RedirectURIs = req.RedirectURIs
	}
	if req.AccessTokenTTLSeconds != nil {
		existing.AccessTokenTTLSeconds = *req.AccessTokenTTLSeconds
	}
	if req.RefreshTokenTTLSeconds != nil {
		existing.RefreshTokenTTLSeconds = *req.RefreshTokenTTLSeconds
	}
	if req.RateLimitPerMin != nil {
		existing.RateLimitPerMin = *req.RateLimitPerMin
	}
	if req.RequireMFA != nil {
		existing.RequireMFA = *req.RequireMFA
	}
	if req.RequireVerifiedEmail != nil {
		existing.RequireVerifiedEmail = *req.RequireVerifiedEmail
	}
	if req.RequireDPoP != nil {
		existing.RequireDPoP = *req.RequireDPoP
	}
	if req.AllowRefreshRotation != nil {
		existing.AllowRefreshRotation = *req.AllowRefreshRotation
	}

	updated, err := s.clientSvc.UpdateClient(r.Context(), existing)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "client.updated", "client", updated.ID, map[string]any{"client_id": updated.ClientID})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRotateClientSecret(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("id")
	var req struct {
		RevokePrevious *bool `json:"revoke_previous"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	revokePrev := true
	if req.RevokePrevious != nil {
		revokePrev = *req.RevokePrevious
	}
	plain, meta, err := s.clientSvc.RotateSecret(r.Context(), clientID, revokePrev)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "client.secret_rotated", "client", clientID, map[string]any{"revoke_previous": revokePrev})
	writeJSON(w, http.StatusOK, map[string]any{
		"client_secret": plain,
		"secret_meta":   meta,
	})
}

func (s *Server) handleListClientSecrets(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("id")
	list, err := s.clientSvc.ListClientSecrets(r.Context(), clientID)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": list})
}

func (s *Server) handleDisableClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.clientSvc.SetStatus(r.Context(), id, "disabled"); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "client.disabled", "client", id, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (s *Server) handleEnableClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.clientSvc.SetStatus(r.Context(), id, "active"); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "client.enabled", "client", id, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "active"})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	list, err := s.userSvc.ListUsers(r.Context(), limit, offset)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": list})
}

func (s *Server) handleAdminRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	var req struct {
		ClientID string `json:"client_id"`
		Reason   string `json:"reason"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Reason == "" {
		req.Reason = "admin_revoked"
	}
	var err error
	if req.ClientID != "" {
		err = s.sessionSvc.RevokeByClient(r.Context(), userID, req.ClientID, req.Reason)
	} else {
		err = s.sessionSvc.RevokeAllForUser(r.Context(), userID, req.Reason)
	}
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "user.sessions_revoked", "user", userID, map[string]any{"client_id": req.ClientID, "reason": req.Reason})
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleAdminUpdateUserStatus(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	var req struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	actor := middleware.AdminActorFromRequest(r)
	if err := s.userSvc.UpdateStatus(r.Context(), userID, identity.UserStatus(req.Status), req.Reason, actor); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "user.status_updated", "user", userID, map[string]any{"status": req.Status, "reason": req.Reason})
	writeJSON(w, http.StatusOK, map[string]string{"status": req.Status})
}

func (s *Server) handleListKeys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": s.keyProvider.ListMetadata()})
}

func (s *Server) handleRotateSigningKey(w http.ResponseWriter, r *http.Request) {
	meta, err := s.keyProvider.RotateKey()
	if err != nil {
		s.logger.Error("key_rotation_failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "key rotation failed")
		return
	}
	s.recordAdminAudit(r, "key.rotated", "signing_key", meta.KID, map[string]any{"algorithm": meta.Algorithm})
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleAdminListDeadLetterOutbox(w http.ResponseWriter, r *http.Request) {
	eventsList, err := s.store.ListDeadLetterOutbox(r.Context(), 100)
	if err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dead_letter_events": eventsList})
}

func (s *Server) handleAdminRequeueOutbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.RequeueDeadLetterOutbox(r.Context(), id); err != nil {
		s.mapDomainError(w, r, err)
		return
	}
	s.recordAdminAudit(r, "outbox.requeued", "outbox_event", id, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"requeued": true})
}

func (s *Server) mapDomainError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrProviderNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, identity.ErrAlreadyExists), errors.Is(err, identity.ErrAccountLinkRequired):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, identity.ErrValidation), errors.Is(err, identity.ErrInvalidInvite), errors.Is(err, identity.ErrInvalidRedirectURI):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, identity.ErrInvalidCredentials), errors.Is(err, identity.ErrUnauthorizedClient), errors.Is(err, identity.ErrInvalidMFACode):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, identity.ErrDPoPRequired), errors.Is(err, identity.ErrInvalidDPoP), errors.Is(err, jwt.ErrInvalidDPoP):
		writeError(w, http.StatusUnauthorized, "invalid_dpop", err.Error())
	case errors.Is(err, identity.ErrDualControlRequired):
		writeError(w, http.StatusForbidden, "dual_control_required", err.Error())
	case errors.Is(err, identity.ErrStepUpRequired):
		writeError(w, http.StatusForbidden, "step_up_required", err.Error())
	case errors.Is(err, identity.ErrEmailNotVerified):
		writeError(w, http.StatusForbidden, "email_not_verified", err.Error())
	case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrPATForbidden), errors.Is(err, identity.ErrUserNotActive), errors.Is(err, identity.ErrClientDisabled), errors.Is(err, identity.ErrGrantNotAllowed), errors.Is(err, identity.ErrScopeNotAllowed), errors.Is(err, identity.ErrRegistrationDisabled), errors.Is(err, identity.ErrMFAEnrollmentRequired):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, identity.ErrTokenRevoked), errors.Is(err, identity.ErrTokenReused), errors.Is(err, identity.ErrSessionRevoked), errors.Is(err, identity.ErrChallengeInvalid), errors.Is(err, jwt.ErrTokenExpired):
		writeError(w, http.StatusUnauthorized, "invalid_token", err.Error())
	case errors.Is(err, identity.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "rate_limited", err.Error())
	case errors.Is(err, cryptography.ErrHasherBusy):
		writeError(w, http.StatusServiceUnavailable, "service_busy", err.Error())
	default:
		s.logger.Error("internal_server_error", "method", r.Method, "path", r.URL.Path, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "an internal error occurred")
	}
}

func extractClientAuth(r *http.Request, bodyID, bodySecret string) (clientID, clientSecret, authMethod string, err error) {
	basicID, basicSecret, hasBasic := r.BasicAuth()
	if hasBasic {
		if bodySecret != "" || (bodyID != "" && bodyID != basicID) {
			return "", "", "", errors.New("multiple client authentication mechanisms provided")
		}
		if basicID == "" {
			return "", "", "", errors.New("missing client_id in Basic Authorization header")
		}
		return basicID, basicSecret, clients.AuthMethodClientSecretBasic, nil
	}
	if bodySecret != "" {
		return bodyID, bodySecret, clients.AuthMethodClientSecretPost, nil
	}
	return bodyID, "", clients.AuthMethodNone, nil
}

func normalizeScopes(scopeStr string, scopesSlice []string) []string {
	if len(scopesSlice) > 0 {
		return scopesSlice
	}
	if strings.TrimSpace(scopeStr) == "" {
		return nil
	}
	return strings.Fields(scopeStr)
}

func decodeFormOrJSON(w http.ResponseWriter, r *http.Request, jsonDst any, applyForm func(url.Values)) error {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		if r.Body == nil {
			return errors.New("empty request body")
		}
		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			return errors.New("invalid form body")
		}
		vals, err := url.ParseQuery(string(rawBody))
		if err != nil {
			return errors.New("malformed form body")
		}
		applyForm(vals)
		return nil
	}
	return decodeJSON(r, jsonDst)
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	err := decodeJSON(r, dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": msg,
	})
}
