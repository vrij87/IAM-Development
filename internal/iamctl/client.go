package iamctl

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/rbac"
)

// ClientConfig configures how iamctl connects to identity-service admin and public listeners.
type ClientConfig struct {
	AdminURL           string
	PublicURL          string
	AdminSecret        string
	AdminToken         string
	TLSCACertFile      string
	TLSCertFile        string
	TLSKeyFile         string
	InsecureSkipVerify bool
	HTTPClient         *http.Client
}

// APIError represents an HTTP JSON error response returned by identity-service.
type APIError struct {
	StatusCode int
	Code       string `json:"error"`
	Message    string `json:"message"`
	RawBody    string `json:"-"`
}

func (e *APIError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.RawBody)
}

// OIDCDiscovery holds the subset of /.well-known/openid-configuration needed for .env generation.
type OIDCDiscovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// CreateClientPayload matches POST /v1/admin/clients.
type CreateClientPayload struct {
	TenantID               string   `json:"tenant_id,omitempty"`
	ApplicationSlug        string   `json:"application_slug,omitempty"`
	ApplicationName        string   `json:"application_name,omitempty"`
	ClientID               string   `json:"client_id"`
	Name                   string   `json:"name"`
	ClientType             string   `json:"client_type"`
	AuthMethod             string   `json:"auth_method,omitempty"`
	AllowedGrantTypes      []string `json:"allowed_grant_types,omitempty"`
	AllowedScopes          []string `json:"allowed_scopes,omitempty"`
	DefaultScopes          []string `json:"default_scopes,omitempty"`
	AllowedAudiences       []string `json:"allowed_audiences,omitempty"`
	RedirectURIs           []string `json:"redirect_uris,omitempty"`
	AccessTokenTTLSeconds  int      `json:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLSeconds int      `json:"refresh_token_ttl_seconds,omitempty"`
	RateLimitPerMin        int      `json:"rate_limit_per_min,omitempty"`
	RequireMFA             bool     `json:"require_mfa"`
	RequireVerifiedEmail   bool     `json:"require_verified_email"`
	RequireDPoP            bool     `json:"require_dpop"`
	AllowRefreshRotation   *bool    `json:"allow_refresh_rotation,omitempty"`
}

// UpdateClientPayload matches PATCH /v1/admin/clients/{id}.
type UpdateClientPayload struct {
	Name                   *string   `json:"name,omitempty"`
	AuthMethod             *string   `json:"auth_method,omitempty"`
	AllowedGrantTypes      *[]string `json:"allowed_grant_types,omitempty"`
	AllowedScopes          *[]string `json:"allowed_scopes,omitempty"`
	DefaultScopes          *[]string `json:"default_scopes,omitempty"`
	AllowedAudiences       *[]string `json:"allowed_audiences,omitempty"`
	RedirectURIs           *[]string `json:"redirect_uris,omitempty"`
	AccessTokenTTLSeconds  *int      `json:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLSeconds *int      `json:"refresh_token_ttl_seconds,omitempty"`
	RateLimitPerMin        *int      `json:"rate_limit_per_min,omitempty"`
	RequireMFA             *bool     `json:"require_mfa,omitempty"`
	RequireVerifiedEmail   *bool     `json:"require_verified_email,omitempty"`
	RequireDPoP            *bool     `json:"require_dpop,omitempty"`
	AllowRefreshRotation   *bool     `json:"allow_refresh_rotation,omitempty"`
}

// CreateUserPayload matches POST /v1/admin/users.
type CreateUserPayload struct {
	TenantID    string `json:"tenant_id,omitempty"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name,omitempty"`
	GivenName   string `json:"given_name,omitempty"`
	FamilyName  string `json:"family_name,omitempty"`
}

// AdminAPI defines the operations used by declarative reconciliation.
type AdminAPI interface {
	DiscoverOIDC(ctx context.Context, publicBaseURL string) (OIDCDiscovery, error)

	ListTenants(ctx context.Context) ([]identity.Tenant, error)
	CreateTenant(ctx context.Context, slug, name string) (identity.Tenant, error)

	ListClients(ctx context.Context) ([]identity.OAuthClient, error)
	CreateClient(ctx context.Context, in CreateClientPayload) (clients.RegisterClientResult, error)
	UpdateClient(ctx context.Context, clientID string, in UpdateClientPayload) (identity.OAuthClient, error)
	RotateClientSecret(ctx context.Context, clientID string, revokePrevious bool) (string, error)
	GetClientAuthorization(ctx context.Context, clientID string) (identity.AuthorizationSummary, error)
	AssignClientRole(ctx context.Context, clientID, role string) error

	ListPermissions(ctx context.Context) ([]identity.Permission, error)
	CreatePermission(ctx context.Context, name, description string) (identity.Permission, error)

	ListRoles(ctx context.Context) ([]identity.Role, error)
	CreateRole(ctx context.Context, name, description string, appID, tenantID *string, grants []rbac.PermissionGrantInput) (identity.Role, error)
	UpdateRole(ctx context.Context, roleID, description string, appID *string) (identity.Role, error)
	AttachRolePermissions(ctx context.Context, roleID string, grants []rbac.PermissionGrantInput) (identity.Role, error)
	DetachRolePermission(ctx context.Context, roleID, permission string) (identity.Role, error)

	ListGroups(ctx context.Context) ([]identity.Group, error)
	CreateGroup(ctx context.Context, tenantID, name, description string) (identity.Group, error)
	UpdateGroup(ctx context.Context, groupID, name, description string) (identity.Group, error)
	AssignGroupRole(ctx context.Context, groupID, role string) error
	AddGroupMember(ctx context.Context, groupID, userID string) error

	ListAllUsers(ctx context.Context) ([]identity.User, error)
	CreateUser(ctx context.Context, in CreateUserPayload) (identity.User, error)
	GetUserAuthorization(ctx context.Context, userID, applicationID string) (identity.AuthorizationSummary, error)
	AssignUserRole(ctx context.Context, userID, role string) error
	GetUserAttributes(ctx context.Context, userID string) (map[string]any, error)
	SetUserAttributes(ctx context.Context, userID string, attrs map[string]any) error
}

// HTTPAdminClient implements AdminAPI over HTTP(S).
type HTTPAdminClient struct {
	adminURL    string
	publicURL   string
	adminSecret string
	adminToken  string
	http        *http.Client
}

// NewHTTPAdminClient builds an HTTPAdminClient from ClientConfig.
func NewHTTPAdminClient(cfg ClientConfig) (*HTTPAdminClient, error) {
	adminURL := strings.TrimRight(strings.TrimSpace(cfg.AdminURL), "/")
	if adminURL == "" {
		adminURL = "http://127.0.0.1:8081"
	}
	publicURL := strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")

	hc := cfg.HTTPClient
	if hc == nil {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
		}
		if cfg.TLSCACertFile != "" {
			pemBytes, err := os.ReadFile(cfg.TLSCACertFile)
			if err != nil {
				return nil, fmt.Errorf("read TLS CA cert %q: %w", cfg.TLSCACertFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("parse TLS CA cert %q: no certificates found", cfg.TLSCACertFile)
			}
			tlsCfg.RootCAs = pool
		}
		if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
			if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
				return nil, fmt.Errorf("both tls cert and tls key files must be provided together")
			}
			cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
			if err != nil {
				return nil, fmt.Errorf("load client TLS keypair: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		hc = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}

	return &HTTPAdminClient{
		adminURL:    adminURL,
		publicURL:   publicURL,
		adminSecret: strings.TrimSpace(cfg.AdminSecret),
		adminToken:  strings.TrimSpace(cfg.AdminToken),
		http:        hc,
	}, nil
}

func (c *HTTPAdminClient) doJSON(ctx context.Context, baseURL, method, path string, reqBody, dst any, withAdminAuth bool) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request %s %s: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withAdminAuth {
		if c.adminToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.adminToken)
		} else if c.adminSecret != "" {
			req.Header.Set("X-Admin-Secret", c.adminSecret)
		}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			RawBody:    strings.TrimSpace(string(raw)),
		}
		_ = json.Unmarshal(raw, apiErr)
		return apiErr
	}
	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode response %s %s: %w", method, path, err)
		}
	}
	return nil
}

func (c *HTTPAdminClient) DiscoverOIDC(ctx context.Context, publicBaseURL string) (OIDCDiscovery, error) {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		base = c.publicURL
	}
	if base == "" {
		return OIDCDiscovery{}, fmt.Errorf("no public URL configured")
	}
	var out OIDCDiscovery
	if err := c.doJSON(ctx, base, http.MethodGet, "/.well-known/openid-configuration", nil, &out, false); err != nil {
		return OIDCDiscovery{}, err
	}
	return out, nil
}

func (c *HTTPAdminClient) ListTenants(ctx context.Context) ([]identity.Tenant, error) {
	var resp struct {
		Tenants []identity.Tenant `json:"tenants"`
	}
	if err := c.doJSON(ctx, c.adminURL, http.MethodGet, "/v1/admin/tenants", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Tenants, nil
}

func (c *HTTPAdminClient) CreateTenant(ctx context.Context, slug, name string) (identity.Tenant, error) {
	var resp identity.Tenant
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/tenants", map[string]string{
		"slug": slug,
		"name": name,
	}, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) ListClients(ctx context.Context) ([]identity.OAuthClient, error) {
	var resp struct {
		Clients []identity.OAuthClient `json:"clients"`
	}
	if err := c.doJSON(ctx, c.adminURL, http.MethodGet, "/v1/admin/clients", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Clients, nil
}

func (c *HTTPAdminClient) CreateClient(ctx context.Context, in CreateClientPayload) (clients.RegisterClientResult, error) {
	var resp clients.RegisterClientResult
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/clients", in, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) UpdateClient(ctx context.Context, clientID string, in UpdateClientPayload) (identity.OAuthClient, error) {
	var resp identity.OAuthClient
	err := c.doJSON(ctx, c.adminURL, http.MethodPatch, "/v1/admin/clients/"+url.PathEscape(clientID), in, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) RotateClientSecret(ctx context.Context, clientID string, revokePrevious bool) (string, error) {
	var resp struct {
		ClientSecret string `json:"client_secret"`
	}
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/clients/"+url.PathEscape(clientID)+"/secrets/rotate", map[string]bool{
		"revoke_previous": revokePrevious,
	}, &resp, true)
	return resp.ClientSecret, err
}

func (c *HTTPAdminClient) GetClientAuthorization(ctx context.Context, clientID string) (identity.AuthorizationSummary, error) {
	var resp identity.AuthorizationSummary
	err := c.doJSON(ctx, c.adminURL, http.MethodGet, "/v1/admin/clients/"+url.PathEscape(clientID)+"/authorization", nil, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) AssignClientRole(ctx context.Context, clientID, role string) error {
	return c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/clients/"+url.PathEscape(clientID)+"/roles", map[string]string{
		"role": role,
	}, nil, true)
}

func (c *HTTPAdminClient) ListPermissions(ctx context.Context) ([]identity.Permission, error) {
	var resp struct {
		Permissions []identity.Permission `json:"permissions"`
	}
	if err := c.doJSON(ctx, c.adminURL, http.MethodGet, "/v1/admin/permissions", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Permissions, nil
}

func (c *HTTPAdminClient) CreatePermission(ctx context.Context, name, description string) (identity.Permission, error) {
	var resp identity.Permission
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/permissions", map[string]string{
		"name":        name,
		"description": description,
	}, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) ListRoles(ctx context.Context) ([]identity.Role, error) {
	var resp struct {
		Roles []identity.Role `json:"roles"`
	}
	if err := c.doJSON(ctx, c.adminURL, http.MethodGet, "/v1/admin/roles", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Roles, nil
}

func (c *HTTPAdminClient) CreateRole(ctx context.Context, name, description string, appID, tenantID *string, grants []rbac.PermissionGrantInput) (identity.Role, error) {
	var resp identity.Role
	body := map[string]any{
		"name":        name,
		"description": description,
		"grants":      grants,
	}
	if appID != nil && *appID != "" {
		body["application_id"] = *appID
	}
	if tenantID != nil && *tenantID != "" {
		body["tenant_id"] = *tenantID
	}
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/roles", body, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) UpdateRole(ctx context.Context, roleID, description string, appID *string) (identity.Role, error) {
	var resp identity.Role
	body := map[string]any{
		"description": description,
	}
	if appID != nil && *appID != "" {
		body["application_id"] = *appID
	}
	err := c.doJSON(ctx, c.adminURL, http.MethodPatch, "/v1/admin/roles/"+url.PathEscape(roleID), body, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) AttachRolePermissions(ctx context.Context, roleID string, grants []rbac.PermissionGrantInput) (identity.Role, error) {
	var resp identity.Role
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/roles/"+url.PathEscape(roleID)+"/permissions", map[string]any{
		"grants": grants,
	}, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) DetachRolePermission(ctx context.Context, roleID, permission string) (identity.Role, error) {
	var resp identity.Role
	err := c.doJSON(ctx, c.adminURL, http.MethodDelete, "/v1/admin/roles/"+url.PathEscape(roleID)+"/permissions/"+url.PathEscape(permission), nil, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) ListGroups(ctx context.Context) ([]identity.Group, error) {
	var resp struct {
		Groups []identity.Group `json:"groups"`
	}
	if err := c.doJSON(ctx, c.adminURL, http.MethodGet, "/v1/admin/groups", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Groups, nil
}

func (c *HTTPAdminClient) CreateGroup(ctx context.Context, tenantID, name, description string) (identity.Group, error) {
	var resp identity.Group
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/groups", map[string]string{
		"tenant_id":   tenantID,
		"name":        name,
		"description": description,
	}, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) UpdateGroup(ctx context.Context, groupID, name, description string) (identity.Group, error) {
	var resp identity.Group
	err := c.doJSON(ctx, c.adminURL, http.MethodPatch, "/v1/admin/groups/"+url.PathEscape(groupID), map[string]string{
		"name":        name,
		"description": description,
	}, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) AssignGroupRole(ctx context.Context, groupID, role string) error {
	return c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/groups/"+url.PathEscape(groupID)+"/roles", map[string]string{
		"role": role,
	}, nil, true)
}

func (c *HTTPAdminClient) AddGroupMember(ctx context.Context, groupID, userID string) error {
	return c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/groups/"+url.PathEscape(groupID)+"/members", map[string]string{
		"user_id": userID,
	}, nil, true)
}

func (c *HTTPAdminClient) ListAllUsers(ctx context.Context) ([]identity.User, error) {
	const pageSize = 200
	var all []identity.User
	for offset := 0; ; offset += pageSize {
		var resp struct {
			Users []identity.User `json:"users"`
		}
		path := fmt.Sprintf("/v1/admin/users?limit=%d&offset=%d", pageSize, offset)
		if err := c.doJSON(ctx, c.adminURL, http.MethodGet, path, nil, &resp, true); err != nil {
			return nil, err
		}
		all = append(all, resp.Users...)
		if len(resp.Users) < pageSize {
			break
		}
	}
	return all, nil
}

func (c *HTTPAdminClient) CreateUser(ctx context.Context, in CreateUserPayload) (identity.User, error) {
	var resp identity.User
	err := c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/users", in, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) GetUserAuthorization(ctx context.Context, userID, applicationID string) (identity.AuthorizationSummary, error) {
	path := "/v1/admin/users/" + url.PathEscape(userID) + "/authorization"
	if applicationID != "" {
		path += "?application_id=" + url.QueryEscape(applicationID)
	}
	var resp identity.AuthorizationSummary
	err := c.doJSON(ctx, c.adminURL, http.MethodGet, path, nil, &resp, true)
	return resp, err
}

func (c *HTTPAdminClient) AssignUserRole(ctx context.Context, userID, role string) error {
	return c.doJSON(ctx, c.adminURL, http.MethodPost, "/v1/admin/users/"+url.PathEscape(userID)+"/roles", map[string]string{
		"role": role,
	}, nil, true)
}

func (c *HTTPAdminClient) GetUserAttributes(ctx context.Context, userID string) (map[string]any, error) {
	var resp struct {
		Attributes map[string]any `json:"attributes"`
	}
	if err := c.doJSON(ctx, c.adminURL, http.MethodGet, "/v1/admin/users/"+url.PathEscape(userID)+"/attributes", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Attributes, nil
}

func (c *HTTPAdminClient) SetUserAttributes(ctx context.Context, userID string, attrs map[string]any) error {
	return c.doJSON(ctx, c.adminURL, http.MethodPut, "/v1/admin/users/"+url.PathEscape(userID)+"/attributes", map[string]any{
		"attributes": attrs,
	}, nil, true)
}
