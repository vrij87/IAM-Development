package config

import (
	"strings"
	"testing"
)

func validProdConfig() Config {
	cfg := Default()
	cfg.Environment = EnvProd
	cfg.Database.DSN = "postgres://iam:prod_pass@db.internal:5432/identity_db?sslmode=require"
	cfg.Redis.Enabled = true
	cfg.Server.TLS = TLSConfig{
		Enabled:  true,
		CertFile: "/etc/certs/iam.crt",
		KeyFile:  "/etc/certs/iam.key",
	}
	cfg.Admin.TLS = TLSConfig{
		Enabled:  true,
		CertFile: "/etc/certs/admin.crt",
		KeyFile:  "/etc/certs/admin.key",
	}
	cfg.Server.TrustedProxies = []string{"10.0.0.0/8", "192.168.10.5"}
	cfg.Crypto.TokenHMACKeyHex = strings.Repeat("ab", 32)
	cfg.Crypto.KeyEncryptionKeyHex = strings.Repeat("cd", 32)
	cfg.Crypto.MFAEncryptionKeyHex = strings.Repeat("ef", 32)
	cfg.Crypto.StateEncryptionKeyHex = strings.Repeat("12", 32)
	cfg.Admin.BootstrapAdminSecret = "prod-super-secret-admin-key-987654321"
	return cfg
}

func TestConfig_ProdFailClosed(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("expected dev Default() to validate, got: %v", err)
	}
	if err := validProdConfig().Validate(); err != nil {
		t.Fatalf("expected valid prod config to pass, got: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"default_hmac_key", func(c *Config) { c.Crypto.TokenHMACKeyHex = defaultTokenHMACKeyHex }},
		{"default_kek", func(c *Config) { c.Crypto.KeyEncryptionKeyHex = defaultKeyEncryptionKeyHex }},
		{"default_mfa_kek", func(c *Config) { c.Crypto.MFAEncryptionKeyHex = defaultMFAEncryptionKeyHex }},
		{"default_state_kek", func(c *Config) { c.Crypto.StateEncryptionKeyHex = defaultStateEncryptionKeyHex }},
		{"same_kek_and_mfa_kek", func(c *Config) { c.Crypto.MFAEncryptionKeyHex = c.Crypto.KeyEncryptionKeyHex }},
		{"same_mfa_and_state_kek", func(c *Config) { c.Crypto.StateEncryptionKeyHex = c.Crypto.MFAEncryptionKeyHex }},
		{"invalid_mfa_key_version", func(c *Config) { c.Crypto.MFAKeyVersion = 0 }},
		{"invalid_state_key_version", func(c *Config) { c.Crypto.StateKeyVersion = 0 }},
		{"default_admin_secret", func(c *Config) { c.Admin.BootstrapAdminSecret = defaultBootstrapAdmin }},
		{"short_admin_secret", func(c *Config) { c.Admin.BootstrapAdminSecret = "short-secret" }},
		{"tls_disabled", func(c *Config) { c.Server.TLS.Enabled = false }},
		{"admin_tls_disabled", func(c *Config) { c.Admin.TLS.Enabled = false }},
		{"disable_bootstrap_with_default_secret", func(c *Config) {
			c.Admin.DisableBootstrapSecret = true
			c.Admin.BootstrapAdminSecret = defaultBootstrapAdmin
		}},
		{"redis_disabled", func(c *Config) { c.Redis.Enabled = false }},
		{"empty_dsn", func(c *Config) { c.Database.DSN = "" }},
		{"insecure_dsn_in_prod", func(c *Config) {
			c.Database.DSN = "postgres://iam:prod_pass@db.internal:5432/identity_db?sslmode=disable"
		}},
		{"bad_trusted_proxy", func(c *Config) { c.Server.TrustedProxies = []string{"not-a-cidr"} }},
		{"open_registration_in_prod", func(c *Config) { c.Registration.Mode = RegistrationOpen }},
		{"invalid_registration_mode", func(c *Config) { c.Registration.Mode = "magic" }},
		{"same_admin_and_public_addr", func(c *Config) { c.Admin.Address = c.Server.Address }},
		{"cors_wildcard_forbidden", func(c *Config) { c.CORS.AllowedOrigins = []string{"*"} }},
		{"cors_subdomain_wildcard_forbidden", func(c *Config) { c.CORS.AllowedOrigins = []string{"https://*.example.com"} }},
		{"cors_http_in_prod_forbidden", func(c *Config) { c.CORS.AllowedOrigins = []string{"http://app.example.com"} }},
		{"cors_credentials_without_origins", func(c *Config) { c.CORS.AllowCredentials = true }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validProdConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected prod validation failure for %s", tc.name)
			}
		})
	}

	t.Run("disable_bootstrap_allows_cleared_secret_in_prod", func(t *testing.T) {
		cfg := validProdConfig()
		cfg.Admin.DisableBootstrapSecret = true
		cfg.Admin.BootstrapAdminSecret = ""
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected prod config with DisableBootstrapSecret=true and cleared secret to pass, got: %v", err)
		}
	})

	t.Run("prod_example_yaml_loads_and_validates_with_secret_env", func(t *testing.T) {
		t.Setenv("IAM_DATABASE_DSN", "postgres://iam:prod_pass@pg.internal:5432/identity_db?sslmode=require")
		t.Setenv("IAM_REDIS_PASSWORD", "redis-prod-secret")
		t.Setenv("IAM_SMTP_USERNAME", "smtp-user")
		t.Setenv("IAM_SMTP_PASSWORD", "smtp-pass")
		t.Setenv("IAM_TOKEN_HMAC_KEY", strings.Repeat("aa", 32))
		t.Setenv("IAM_KEY_ENCRYPTION_KEY", strings.Repeat("bb", 32))
		t.Setenv("IAM_MFA_ENCRYPTION_KEY", strings.Repeat("cc", 32))
		t.Setenv("IAM_STATE_ENCRYPTION_KEY", strings.Repeat("dd", 32))
		if _, err := Load("../../configs/config.prod.example.yaml"); err != nil {
			t.Fatalf("expected config.prod.example.yaml with secret overrides to validate, got: %v", err)
		}
	})
}
