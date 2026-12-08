package middleware

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/pkg/jwt"
)

type contextKey string

const (
	claimsContextKey   contextKey = "access_claims"
	rawTokenContextKey contextKey = "raw_access_token"
	clientIPContextKey contextKey = "resolved_client_ip"
)

var (
	ErrInvalidRemoteAddr   = errors.New("invalid remote address")
	ErrInvalidForwardedFor = errors.New("malformed or invalid X-Forwarded-For header")
)

// TrustedProxyResolver validates immediate peers against trusted proxy CIDRs
// and resolves originating client IPs from X-Forwarded-For right-to-left.
type TrustedProxyResolver struct {
	prefixes []netip.Prefix
}

// NewTrustedProxyResolver parses a list of trusted proxy IPs or CIDR ranges.
func NewTrustedProxyResolver(entries []string) (*TrustedProxyResolver, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(entry, "/") {
			parsed, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("parse trusted proxy prefix %q: %w", entry, err)
			}
			p = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits())
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return nil, fmt.Errorf("parse trusted proxy addr %q: %w", entry, err)
			}
			addr = addr.Unmap()
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		prefixes = append(prefixes, p)
	}
	return &TrustedProxyResolver{prefixes: prefixes}, nil
}

// IsTrusted reports whether addr falls inside any configured trusted proxy CIDR.
func (tpr *TrustedProxyResolver) IsTrusted(addr netip.Addr) bool {
	if tpr == nil || len(tpr.prefixes) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	for _, p := range tpr.prefixes {
		if p.Contains(unmapped) {
			return true
		}
	}
	return false
}

// ResolveClientIP determines the originating client IP:
// 1. Validate the immediate peer against configured trusted proxy CIDRs.
// 2. If the peer is not a trusted proxy, ignore X-Forwarded-For and return the peer IP.
// 3. If the peer is trusted and X-Forwarded-For is present, validate every entry in the chain
//    and traverse right-to-left, skipping trusted proxies and returning the first untrusted IP.
func (tpr *TrustedProxyResolver) ResolveClientIP(r *http.Request) (string, error) {
	peer, err := parsePeerAddr(r.RemoteAddr)
	if err != nil {
		return "", ErrInvalidRemoteAddr
	}

	if !tpr.IsTrusted(peer) {
		return peer.String(), nil
	}

	xffValues := r.Header.Values("X-Forwarded-For")
	if len(xffValues) == 0 {
		return peer.String(), nil
	}

	chain := make([]netip.Addr, 0, len(xffValues))
	for _, headerVal := range xffValues {
		parts := strings.Split(headerVal, ",")
		for _, part := range parts {
			token := strings.TrimSpace(part)
			if token == "" {
				return "", fmt.Errorf("%w: empty chain entry", ErrInvalidForwardedFor)
			}
			addr, err := netip.ParseAddr(token)
			if err != nil {
				return "", fmt.Errorf("%w: invalid ip %q", ErrInvalidForwardedFor, token)
			}
			chain = append(chain, addr.Unmap())
		}
	}

	if len(chain) == 0 {
		return "", fmt.Errorf("%w: empty header", ErrInvalidForwardedFor)
	}

	for i := len(chain) - 1; i >= 0; i-- {
		if !tpr.IsTrusted(chain[i]) {
			return chain[i].String(), nil
		}
	}

	return chain[0].String(), nil
}

func parsePeerAddr(remoteAddr string) (netip.Addr, error) {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return netip.Addr{}, ErrInvalidRemoteAddr
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().Unmap(), nil
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap(), nil
	}
	host, _, err := net.SplitHostPort(raw)
	if err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap(), nil
		}
	}
	return netip.Addr{}, ErrInvalidRemoteAddr
}

// WithClientIP resolves and attaches the validated client IP to request context,
// rejecting malformed X-Forwarded-For chains sent via trusted proxies with 400 Bad Request.
func WithClientIP(resolver *TrustedProxyResolver, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, err := resolver.ResolveClientIP(r)
		if err != nil {
			if errors.Is(err, ErrInvalidForwardedFor) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_forwarded_for","message":"malformed X-Forwarded-For header"}`))
				return
			}
			ip = r.RemoteAddr
		}
		ctx := context.WithValue(r.Context(), clientIPContextKey, ip)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WithSecurityHeaders adds defensive HTTP headers (including HSTS when TLS is active and strict CSP).
func WithSecurityHeaders(tlsEnabled bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if tlsEnabled {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// WithRequestLogging emits structured request logs using slog.
func WithRequestLogging(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		logger.Info("http_request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"remote_ip", ExtractClientIP(r),
		)
	})
}

// WithRequestMetrics records status-class HTTP counts per listener plane (public vs admin).
func WithRequestMetrics(plane string, record func(plane string, status int), next http.Handler) http.Handler {
	if record == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		record(plane, rw.status)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// PATVerifier validates scoped, non-admin Personal Access Tokens (iam_pat_...).
type PATVerifier interface {
	VerifyPAT(ctx context.Context, rawToken string) (jwt.AccessTokenClaims, error)
}

func authenticateAccessCredential(tokenSvc *tokens.Service, patVerifier PATVerifier, r *http.Request) (jwt.AccessTokenClaims, string, int, string) {
	authHeader := r.Header.Get("Authorization")
	switch {
	case strings.HasPrefix(authHeader, "Bearer "):
		raw := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if strings.HasPrefix(raw, "iam_pat_") {
			if patVerifier == nil {
				return jwt.AccessTokenClaims{}, "", http.StatusForbidden, `{"error":"forbidden","message":"personal access tokens are not permitted on interactive or admin endpoints"}`
			}
			claims, err := patVerifier.VerifyPAT(r.Context(), raw)
			if err != nil {
				return jwt.AccessTokenClaims{}, "", http.StatusUnauthorized, `{"error":"unauthorized","message":"invalid or revoked personal access token"}`
			}
			return claims, raw, 0, ""
		}
		claims, err := tokenSvc.VerifyAccessToken(r.Context(), raw)
		if err != nil {
			return jwt.AccessTokenClaims{}, "", http.StatusUnauthorized, `{"error":"unauthorized","message":"invalid or revoked access token"}`
		}
		if claims.Confirmation != nil && claims.Confirmation.JKT != "" {
			return jwt.AccessTokenClaims{}, "", http.StatusUnauthorized, `{"error":"invalid_dpop","message":"sender-constrained token must use Authorization: DPoP"}`
		}
		return claims, raw, 0, ""

	case strings.HasPrefix(authHeader, "DPoP "):
		raw := strings.TrimSpace(strings.TrimPrefix(authHeader, "DPoP "))
		claims, err := tokenSvc.VerifyAccessToken(r.Context(), raw)
		if err != nil {
			return jwt.AccessTokenClaims{}, "", http.StatusUnauthorized, `{"error":"unauthorized","message":"invalid or revoked access token"}`
		}
		if claims.Confirmation == nil || claims.Confirmation.JKT == "" {
			return jwt.AccessTokenClaims{}, "", http.StatusUnauthorized, `{"error":"invalid_dpop","message":"access token is not DPoP sender-constrained"}`
		}
		proofRes, err := tokenSvc.VerifyDPoPProof(r.Context(), r.Header.Get("DPoP"), r.Method, jwt.ExpectedRequestHTU(r), raw)
		if err != nil || subtle.ConstantTimeCompare([]byte(proofRes.JKT), []byte(claims.Confirmation.JKT)) != 1 {
			return jwt.AccessTokenClaims{}, "", http.StatusUnauthorized, `{"error":"invalid_dpop","message":"invalid DPoP proof or key thumbprint mismatch"}`
		}
		return claims, raw, 0, ""

	default:
		return jwt.AccessTokenClaims{}, "", http.StatusUnauthorized, `{"error":"unauthorized","message":"missing bearer token"}`
	}
}

// RequireBearerAuth verifies Bearer JWT or DPoP-bound JWT via tokens.Service (signature, exp, JTI revocation, session active, and optional DPoP proof).
func RequireBearerAuth(tokenSvc *tokens.Service, next http.Handler) http.Handler {
	return RequireBearerOrPATAuth(tokenSvc, nil, next)
}

// RequireBearerOrPATAuth verifies JWT Bearer, DPoP-bound JWT, or (when patVerifier != nil) scoped Personal Access Tokens.
func RequireBearerOrPATAuth(tokenSvc *tokens.Service, patVerifier PATVerifier, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, raw, errStatus, errBody := authenticateAccessCredential(tokenSvc, patVerifier, r)
		if errStatus != 0 {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, errBody, errStatus)
			return
		}
		ctx := context.WithValue(r.Context(), claimsContextKey, claims)
		ctx = context.WithValue(ctx, rawTokenContextKey, raw)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireUserBearerAuth wraps RequireBearerAuth and enforces that the presented access token
// represents an interactive user session (rejecting M2M client_credentials and PAT tokens).
func RequireUserBearerAuth(tokenSvc *tokens.Service, next http.Handler) http.Handler {
	return RequireBearerAuth(tokenSvc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok || claims.TokenUse == "m2m" || claims.TokenUse == "pat" || claims.SessionID == "" || strings.HasPrefix(claims.Subject, "client:") {
			http.Error(w, `{"error":"forbidden","message":"interactive user session token required"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// LiveAuthzResolver resolves current RBAC roles and permissions for a verified access token.
type LiveAuthzResolver interface {
	ResolveTokenAuthorization(ctx context.Context, claims jwt.AccessTokenClaims) (identity.AuthorizationSummary, error)
}

// AdminDenialAuditor optionally records 403 administrative access denials to immutable audit logs.
type AdminDenialAuditor interface {
	RecordAdminAccessDenied(ctx context.Context, actor, method, path, reason, ip string)
}

// RequireAdminAuth protects administrative endpoints using rate-limiting + constant-time secret check.
func RequireAdminAuth(expectedSecret string, rl cache.RateLimiter, maxAttempts int, window time.Duration, next http.Handler) http.Handler {
	return RequireAdminRBAC(nil, nil, "", expectedSecret, rl, maxAttempts, window, next)
}

// RequireAdminRBAC protects administrative endpoints using EITHER a verified RBAC Bearer JWT
// (holding org:admin, iam:admin, *, or requiredPermission with no explicit deny in both token claims and live store)
// OR the bootstrap X-Admin-Secret header.
func RequireAdminRBAC(
	tokenSvc *tokens.Service,
	liveResolver LiveAuthzResolver,
	requiredPermission string,
	expectedSecret string,
	rl cache.RateLimiter,
	maxAttempts int,
	window time.Duration,
	next http.Handler,
) http.Handler {
	recordDenial := func(r *http.Request, actor, reason string) {
		if auditor, ok := liveResolver.(AdminDenialAuditor); ok && auditor != nil {
			auditor.RecordAdminAccessDenied(r.Context(), actor, r.Method, r.URL.Path, reason, ExtractClientIP(r))
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rl != nil && maxAttempts > 0 {
			ip := ExtractClientIP(r)
			if allowed, _, err := rl.Allow(r.Context(), "admin_rl:"+ip, maxAttempts, window); err == nil && !allowed {
				http.Error(w, `{"error":"rate_limited","message":"too many admin requests"}`, http.StatusTooManyRequests)
				return
			}
		}

		authHeader := r.Header.Get("Authorization")
		if tokenSvc != nil && (strings.HasPrefix(authHeader, "Bearer ") || strings.HasPrefix(authHeader, "DPoP ")) {
			claims, raw, errStatus, errBody := authenticateAccessCredential(tokenSvc, nil, r)
			if errStatus != 0 {
				if strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer ")), "iam_pat_") {
					recordDenial(r, "pat", "pat_admin_forbidden")
					http.Error(w, `{"error":"forbidden","message":"personal access tokens cannot access admin endpoints"}`, http.StatusForbidden)
					return
				}
				http.Error(w, errBody, errStatus)
				return
			}
			actor := actorFromClaims(claims)
			if !hasAdminAudience(claims.Audience) {
				recordDenial(r, actor, "audience_mismatch")
				http.Error(w, `{"error":"forbidden","message":"token audience not authorized for admin plane"}`, http.StatusForbidden)
				return
			}
			if !claims.PermissionsOmitted && !hasAdminAuth(claims.Roles, claims.Permissions, claims.DeniedPermissions, requiredPermission) {
				recordDenial(r, actor, "insufficient_permissions")
				http.Error(w, `{"error":"forbidden","message":"insufficient permissions"}`, http.StatusForbidden)
				return
			}
			if liveResolver != nil {
				live, err := liveResolver.ResolveTokenAuthorization(r.Context(), claims)
				if err != nil || !hasAdminAuth(live.Roles, live.Permissions, live.DeniedPermissions, requiredPermission) {
					recordDenial(r, actor, "authorization_revoked_or_denied")
					http.Error(w, `{"error":"forbidden","message":"authorization has been revoked"}`, http.StatusForbidden)
					return
				}
			} else if claims.PermissionsOmitted && !hasAdminAuth(claims.Roles, nil, claims.DeniedPermissions, "") {
				recordDenial(r, actor, "insufficient_permissions")
				http.Error(w, `{"error":"forbidden","message":"insufficient permissions"}`, http.StatusForbidden)
				return
			}
			ctx := context.WithValue(r.Context(), claimsContextKey, claims)
			ctx = context.WithValue(ctx, rawTokenContextKey, raw)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		provided := r.Header.Get("X-Admin-Secret")
		if expectedSecret == "" {
			recordDenial(r, "anonymous", "bootstrap_secret_disabled")
			http.Error(w, `{"error":"forbidden","message":"bootstrap admin secret is disabled"}`, http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(expectedSecret)) != 1 {
			recordDenial(r, "anonymous", "invalid_admin_secret")
			http.Error(w, `{"error":"forbidden","message":"invalid admin credentials"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func actorFromClaims(claims jwt.AccessTokenClaims) string {
	if strings.HasPrefix(claims.Subject, "client:") {
		return claims.Subject
	}
	return "user:" + claims.Subject
}

func hasAdminAudience(aud []string) bool {
	for _, a := range aud {
		if a == "iam-admin" || a == "iam" {
			return true
		}
	}
	return false
}

func hasAdminAuth(roles, permissions, denied []string, requiredPermission string) bool {
	if requiredPermission != "" && jwt.HasPermission(denied, requiredPermission) {
		return false
	}
	if jwt.HasPermission(denied, "iam:admin") || jwt.HasPermission(denied, "*") {
		return false
	}
	if jwt.HasRole(roles, "org:admin") || jwt.HasPermissionWithDeny(permissions, denied, "iam:admin") || jwt.HasPermissionWithDeny(permissions, denied, "*") {
		return true
	}
	if requiredPermission != "" && jwt.HasPermissionWithDeny(permissions, denied, requiredPermission) {
		return true
	}
	return false
}

// AdminActorFromRequest attributes administrative mutations via mTLS client certificate CN,
// verified JWT subject/client identity, or X-Admin-Actor (bootstrap secret mode only).
func AdminActorFromRequest(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		cert := r.TLS.VerifiedChains[0][0]
		if cert.Subject.CommonName != "" {
			return "mtls:" + cert.Subject.CommonName
		}
	}
	if claims, ok := ClaimsFromContext(r.Context()); ok && claims.Subject != "" {
		if strings.HasPrefix(claims.Subject, "client:") {
			return claims.Subject
		}
		return "user:" + claims.Subject
	}
	if actor := strings.TrimSpace(r.Header.Get("X-Admin-Actor")); actor != "" {
		return actor
	}
	return "admin-api"
}

func ClaimsFromContext(ctx context.Context) (jwt.AccessTokenClaims, bool) {
	c, ok := ctx.Value(claimsContextKey).(jwt.AccessTokenClaims)
	return c, ok
}

func RawTokenFromContext(ctx context.Context) string {
	s, _ := ctx.Value(rawTokenContextKey).(string)
	return s
}

// ExtractClientIP returns the proxy-validated client IP from context, or falls back to parsing r.RemoteAddr.
func ExtractClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPContextKey).(string); ok && ip != "" {
		return ip
	}
	if addr, err := parsePeerAddr(r.RemoteAddr); err == nil {
		return addr.String()
	}
	return r.RemoteAddr
}
