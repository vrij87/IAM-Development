package httpapi

import (
	"net/http"
	"strings"

	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/pkg/middleware"
)

func (s *Server) handleOIDCDiscovery(w http.ResponseWriter, _ *http.Request) {
	issuer := strings.TrimRight(s.tokenSvc.Issuer(), "/")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/authorize",
		"token_endpoint":                        issuer + "/v1/oauth/token",
		"userinfo_endpoint":                     issuer + "/userinfo",
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"revocation_endpoint":                   issuer + "/v1/token/revoke",
		"introspection_endpoint":                issuer + "/v1/token/introspect",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token", "client_credentials"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported": []string{
			"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
			"amr", "sid", "tenant_id", "name", "given_name", "family_name", "email", "email_verified",
		},
	})
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	claims, _ := middleware.ClaimsFromContext(r.Context())
	scopes := strings.Fields(claims.Scope)
	if !tokens.HasScope(scopes, "openid") {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		writeError(w, http.StatusForbidden, "insufficient_scope", "token lacks openid scope required for /userinfo")
		return
	}

	user, err := s.store.GetUserByID(r.Context(), claims.Subject)
	if err != nil || user.Status != identity.UserStatusActive {
		writeError(w, http.StatusUnauthorized, "unauthorized", "user account unavailable")
		return
	}

	out := map[string]any{
		"sub": user.ID,
	}
	if user.TenantID != "" && user.TenantID != identity.DefaultTenantID {
		out["tenant_id"] = user.TenantID
	}
	if tokens.HasScope(scopes, "profile") {
		if user.DisplayName != "" {
			out["name"] = user.DisplayName
		}
		if user.GivenName != "" {
			out["given_name"] = user.GivenName
		}
		if user.FamilyName != "" {
			out["family_name"] = user.FamilyName
		}
	}
	if tokens.HasScope(scopes, "email") {
		out["email"] = user.Email
		out["email_verified"] = user.EmailVerified
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.metrics.RenderPrometheus()))
}
