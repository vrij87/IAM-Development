package iamctl

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

const SupportedAPIVersion = "iam.identity.internal/v1"
const SupportedKind = "AppManifest"

// AppManifest declaratively describes an application's tenant, OAuth client,
// RBAC permissions/roles/groups, and initial users (including first org:admin).
type AppManifest struct {
	APIVersion  string           `yaml:"apiVersion"`
	Kind        string           `yaml:"kind"`
	Issuer      string           `yaml:"issuer,omitempty"`
	Tenant      *TenantSpec      `yaml:"tenant,omitempty"`
	Client      *ClientSpec      `yaml:"client,omitempty"`
	Permissions []PermissionSpec `yaml:"permissions,omitempty"`
	Roles       []RoleSpec       `yaml:"roles,omitempty"`
	Groups      []GroupSpec      `yaml:"groups,omitempty"`
	AdminUser   *UserSpec        `yaml:"admin_user,omitempty"`
	Users       []UserSpec       `yaml:"users,omitempty"`
}

// TenantSpec defines a tenant to ensure exists (by normalized slug).
type TenantSpec struct {
	Slug string `yaml:"slug"`
	Name string `yaml:"name"`
}

// ClientSpec defines the OAuth 2.1 / OIDC client and its Application anchor.
type ClientSpec struct {
	ClientID               string    `yaml:"client_id"`
	Name                   string    `yaml:"name,omitempty"`
	ApplicationSlug        string    `yaml:"application_slug,omitempty"`
	ApplicationName        string    `yaml:"application_name,omitempty"`
	ClientType             string    `yaml:"client_type,omitempty"`
	AuthMethod             string    `yaml:"auth_method,omitempty"`
	AllowedGrantTypes      *[]string `yaml:"allowed_grant_types,omitempty"`
	AllowedScopes          *[]string `yaml:"allowed_scopes,omitempty"`
	DefaultScopes          *[]string `yaml:"default_scopes,omitempty"`
	AllowedAudiences       *[]string `yaml:"allowed_audiences,omitempty"`
	RedirectURIs           *[]string `yaml:"redirect_uris,omitempty"`
	AccessTokenTTLSeconds  *int      `yaml:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLSeconds *int      `yaml:"refresh_token_ttl_seconds,omitempty"`
	RateLimitPerMin        *int      `yaml:"rate_limit_per_min,omitempty"`
	RequireMFA             *bool     `yaml:"require_mfa,omitempty"`
	RequireVerifiedEmail   *bool     `yaml:"require_verified_email,omitempty"`
	RequireDPoP            *bool     `yaml:"require_dpop,omitempty"`
	AllowRefreshRotation   *bool     `yaml:"allow_refresh_rotation,omitempty"`
	Roles                  []string  `yaml:"roles,omitempty"`
}

// PermissionSpec defines an RBAC permission (e.g. "orders:read").
type PermissionSpec struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description,omitempty"`
}

// RoleSpec defines an RBAC role and its allow/deny permissions.
type RoleSpec struct {
	Name              string   `yaml:"name"`
	Description       string   `yaml:"description,omitempty"`
	Scope             string   `yaml:"scope,omitempty"` // "app" (default when client present), "tenant", or "global"
	Permissions       []string `yaml:"permissions,omitempty"`
	DeniedPermissions []string `yaml:"denied_permissions,omitempty"`
}

// GroupSpec defines an RBAC group within the tenant.
type GroupSpec struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description,omitempty"`
	Roles       []string `yaml:"roles,omitempty"`
}

// UserSpec defines a user (such as an initial org:admin) to ensure exists.
type UserSpec struct {
	Email       string         `yaml:"email"`
	Password    string         `yaml:"password,omitempty"`
	PasswordEnv string         `yaml:"password_env,omitempty"`
	Tenant      string         `yaml:"tenant,omitempty"`
	DisplayName string         `yaml:"display_name,omitempty"`
	GivenName   string         `yaml:"given_name,omitempty"`
	FamilyName  string         `yaml:"family_name,omitempty"`
	Roles       []string       `yaml:"roles,omitempty"`
	Groups      []string       `yaml:"groups,omitempty"`
	Attributes  map[string]any `yaml:"attributes,omitempty"`
}

// ParseManifest strictly decodes a single YAML AppManifest document and validates it.
func ParseManifest(raw []byte) (AppManifest, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return AppManifest{}, fmt.Errorf("manifest YAML is empty")
	}
	var m AppManifest
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return AppManifest{}, fmt.Errorf("parse manifest YAML: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return AppManifest{}, fmt.Errorf("manifest must contain a single YAML document")
	}
	if err := ValidateManifest(&m); err != nil {
		return AppManifest{}, err
	}
	return m, nil
}

// ValidateManifest normalizes optional defaults and checks required fields.
func ValidateManifest(m *AppManifest) error {
	if m == nil {
		return fmt.Errorf("manifest is nil")
	}
	if m.APIVersion != "" && m.APIVersion != SupportedAPIVersion {
		return fmt.Errorf("unsupported apiVersion %q (expected %q)", m.APIVersion, SupportedAPIVersion)
	}
	if m.Kind != "" && m.Kind != SupportedKind {
		return fmt.Errorf("unsupported kind %q (expected %q)", m.Kind, SupportedKind)
	}
	m.Issuer = strings.TrimRight(strings.TrimSpace(m.Issuer), "/")

	if m.Tenant != nil {
		m.Tenant.Slug = strings.ToLower(strings.TrimSpace(m.Tenant.Slug))
		m.Tenant.Name = strings.TrimSpace(m.Tenant.Name)
		if m.Tenant.Slug == "" {
			return fmt.Errorf("tenant.slug is required when tenant is specified")
		}
		if strings.ContainsAny(m.Tenant.Slug, " \t\r\n") {
			return fmt.Errorf("tenant.slug must not contain whitespace")
		}
		if m.Tenant.Name == "" {
			m.Tenant.Name = m.Tenant.Slug
		}
	}

	if m.Client != nil {
		c := m.Client
		c.ClientID = strings.TrimSpace(c.ClientID)
		if c.ClientID == "" {
			return fmt.Errorf("client.client_id is required")
		}
		c.Name = strings.TrimSpace(c.Name)
		if c.Name == "" {
			c.Name = c.ClientID
		}
		c.ApplicationSlug = strings.TrimSpace(c.ApplicationSlug)
		c.ApplicationName = strings.TrimSpace(c.ApplicationName)
		c.ClientType = strings.ToLower(strings.TrimSpace(c.ClientType))
		c.AuthMethod = strings.ToLower(strings.TrimSpace(c.AuthMethod))
		if c.ClientType == "" {
			if c.AuthMethod == "none" {
				c.ClientType = "public"
			} else {
				c.ClientType = "confidential"
			}
		}
		switch c.ClientType {
		case "confidential", "public":
		default:
			return fmt.Errorf("client.client_type must be 'confidential' or 'public', got %q", c.ClientType)
		}
		if c.ClientType == "public" && c.AuthMethod != "" && c.AuthMethod != "none" {
			return fmt.Errorf("public client must use auth_method 'none', got %q", c.AuthMethod)
		}
		if c.ClientType == "confidential" {
			if c.AuthMethod == "" {
				c.AuthMethod = "client_secret_basic"
			}
			if c.AuthMethod != "client_secret_basic" && c.AuthMethod != "client_secret_post" {
				return fmt.Errorf("confidential client auth_method must be 'client_secret_basic' or 'client_secret_post', got %q", c.AuthMethod)
			}
		} else if c.AuthMethod == "" {
			c.AuthMethod = "none"
		}
		if c.AccessTokenTTLSeconds != nil && *c.AccessTokenTTLSeconds <= 0 {
			return fmt.Errorf("client.access_token_ttl_seconds must be positive")
		}
		if c.RefreshTokenTTLSeconds != nil && *c.RefreshTokenTTLSeconds <= 0 {
			return fmt.Errorf("client.refresh_token_ttl_seconds must be positive")
		}
		if c.RateLimitPerMin != nil && *c.RateLimitPerMin < 0 {
			return fmt.Errorf("client.rate_limit_per_min must not be negative")
		}
	}

	seenPerms := make(map[string]bool, len(m.Permissions))
	for i := range m.Permissions {
		m.Permissions[i].Name = strings.TrimSpace(m.Permissions[i].Name)
		m.Permissions[i].Description = strings.TrimSpace(m.Permissions[i].Description)
		name := m.Permissions[i].Name
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			return fmt.Errorf("permissions[%d].name must be a non-empty token without whitespace", i)
		}
		if seenPerms[name] {
			return fmt.Errorf("duplicate permission %q in manifest", name)
		}
		seenPerms[name] = true
	}

	seenRoles := make(map[string]bool, len(m.Roles))
	for i := range m.Roles {
		r := &m.Roles[i]
		r.Name = strings.TrimSpace(r.Name)
		r.Description = strings.TrimSpace(r.Description)
		r.Scope = strings.ToLower(strings.TrimSpace(r.Scope))
		if r.Name == "" || strings.ContainsAny(r.Name, " \t\r\n") {
			return fmt.Errorf("roles[%d].name must be a non-empty token without whitespace", i)
		}
		if seenRoles[r.Name] {
			return fmt.Errorf("duplicate role %q in manifest", r.Name)
		}
		seenRoles[r.Name] = true
		switch r.Scope {
		case "", "app", "tenant", "global":
		default:
			return fmt.Errorf("roles[%d].scope must be 'app', 'tenant', or 'global', got %q", i, r.Scope)
		}
		if r.Scope == "app" && m.Client == nil {
			return fmt.Errorf("roles[%d] (%q) uses scope 'app' but no client is defined", i, r.Name)
		}
		allowSet := make(map[string]bool, len(r.Permissions))
		for _, p := range r.Permissions {
			p = strings.TrimSpace(p)
			if p == "" {
				return fmt.Errorf("roles[%d].permissions contains an empty permission name", i)
			}
			allowSet[p] = true
		}
		for _, dp := range r.DeniedPermissions {
			dp = strings.TrimSpace(dp)
			if dp == "" {
				return fmt.Errorf("roles[%d].denied_permissions contains an empty permission name", i)
			}
			if allowSet[dp] {
				return fmt.Errorf("role %q lists permission %q in both permissions and denied_permissions", r.Name, dp)
			}
		}
	}

	seenGroups := make(map[string]bool, len(m.Groups))
	for i := range m.Groups {
		g := &m.Groups[i]
		g.Name = strings.TrimSpace(g.Name)
		g.Description = strings.TrimSpace(g.Description)
		if g.Name == "" || strings.ContainsAny(g.Name, " \t\r\n") {
			return fmt.Errorf("groups[%d].name must be a non-empty token without whitespace", i)
		}
		if seenGroups[g.Name] {
			return fmt.Errorf("duplicate group %q in manifest", g.Name)
		}
		seenGroups[g.Name] = true
	}

	seenEmails := make(map[string]bool)
	checkUser := func(label string, u *UserSpec) error {
		u.Email = strings.TrimSpace(u.Email)
		if u.Email == "" || !strings.Contains(u.Email, "@") || strings.ContainsAny(u.Email, "<> \t\r\n") {
			return fmt.Errorf("%s.email must be a valid bare email address", label)
		}
		norm := strings.ToLower(u.Email)
		if seenEmails[norm] {
			return fmt.Errorf("duplicate user email %q in manifest", u.Email)
		}
		seenEmails[norm] = true
		return nil
	}
	if m.AdminUser != nil {
		if err := checkUser("admin_user", m.AdminUser); err != nil {
			return err
		}
		if len(m.AdminUser.Roles) == 0 {
			m.AdminUser.Roles = []string{"org:admin"}
		}
	}
	for i := range m.Users {
		if err := checkUser(fmt.Sprintf("users[%d]", i), &m.Users[i]); err != nil {
			return err
		}
	}

	if m.Tenant == nil && m.Client == nil && len(m.Permissions) == 0 && len(m.Roles) == 0 && len(m.Groups) == 0 && m.AdminUser == nil && len(m.Users) == 0 {
		return fmt.Errorf("manifest contains no resources to apply")
	}
	return nil
}

// StarterManifestYAML returns a documented starter AppManifest template.
func StarterManifestYAML() string {
	return `apiVersion: iam.identity.internal/v1
kind: AppManifest

# Optional public issuer override (auto-discovered via /.well-known/openid-configuration if reachable)
issuer: "http://localhost:8080"

tenant:
  slug: "acme"
  name: "Acme Corporation"

client:
  client_id: "acme-web"
  name: "Acme Web Application"
  application_slug: "acme-web"
  application_name: "Acme Web"
  client_type: "confidential" # confidential | public
  auth_method: "client_secret_basic" # client_secret_basic | client_secret_post | none
  allowed_grant_types:
    - "authorization_code"
    - "refresh_token"
    - "client_credentials"
  allowed_scopes:
    - "openid"
    - "profile"
    - "email"
  default_scopes:
    - "openid"
    - "profile"
    - "email"
  allowed_audiences:
    - "https://api.acme.example.com"
  redirect_uris:
    - "http://localhost:3000/api/auth/callback/iam"
    - "https://app.acme.example.com/callback"
  access_token_ttl_seconds: 600
  refresh_token_ttl_seconds: 2592000
  rate_limit_per_min: 120
  require_mfa: false
  require_verified_email: false
  require_dpop: false
  allow_refresh_rotation: true

permissions:
  - name: "orders:read"
    description: "Read orders"
  - name: "orders:write"
    description: "Create and modify orders"

roles:
  - name: "acme:viewer"
    description: "Read-only access to Acme orders"
    scope: "app" # app | tenant | global
    permissions:
      - "orders:read"
  - name: "acme:editor"
    description: "Full access to Acme orders"
    scope: "app"
    permissions:
      - "orders:read"
      - "orders:write"

# Optional initial super-admin bootstrap account (defaults roles to ["org:admin"])
# admin_user:
#   email: "admin@acme.example.com"
#   password_env: "ACME_ADMIN_PASSWORD"
#   display_name: "Acme Admin"
#   roles:
#     - "org:admin"
#     - "acme:editor"
`
}
