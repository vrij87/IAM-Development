package config

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	EnvDev  = "dev"
	EnvProd = "prod"

	RegistrationAdminOnly = "admin_only"
	RegistrationInvite    = "invite"
	RegistrationOpen      = "open"

	defaultTokenHMACKeyHex      = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	defaultKeyEncryptionKeyHex  = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	defaultMFAEncryptionKeyHex  = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	defaultStateEncryptionKeyHex = "22334455667788990011aabbccddeeff22334455667788990011aabbccddeeff"
	defaultBootstrapAdmin       = "dev-bootstrap-admin-secret-change-me"
)

// Config holds all configuration for the Identity & Token Service.
type Config struct {
	Environment  string             `yaml:"environment"`
	Server       ServerConfig       `yaml:"server"`
	Issuer       string             `yaml:"issuer"`
	Database     DatabaseConfig     `yaml:"database"`
	Redis        RedisConfig        `yaml:"redis"`
	Kafka        KafkaConfig        `yaml:"kafka"`
	Email        EmailConfig        `yaml:"email"`
	Crypto       CryptoConfig       `yaml:"crypto"`
	Tokens       TokensConfig       `yaml:"tokens"`
	MFA          MFAConfig          `yaml:"mfa"`
	Recovery     RecoveryConfig     `yaml:"recovery"`
	Social       SocialConfig       `yaml:"social"`
	Registration RegistrationConfig `yaml:"registration"`
	RateLimit    RateLimitConfig    `yaml:"rate_limit"`
	Admin        AdminConfig        `yaml:"admin"`
	CORS         CORSConfig         `yaml:"cors"`
	WebAuthn     WebAuthnConfig     `yaml:"webauthn"`
	PAT          PATConfig          `yaml:"pat"`
	Maintenance  MaintenanceConfig  `yaml:"maintenance"`
}

type CORSConfig struct {
	AllowedOrigins   []string `yaml:"allowed_origins"`
	AllowCredentials bool     `yaml:"allow_credentials"`
}

type ServerConfig struct {
	Address         string        `yaml:"address"`
	ReadTimeout     time.Duration `yaml:"read_timeout"`
	WriteTimeout    time.Duration `yaml:"write_timeout"`
	IdleTimeout     time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	MaxHeaderBytes  int           `yaml:"max_header_bytes"`
	TrustedProxies  []string      `yaml:"trusted_proxies"`
	TLS             TLSConfig     `yaml:"tls"`
}

type TLSConfig struct {
	Enabled      bool   `yaml:"enabled"`
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	ClientCAFile string `yaml:"client_ca_file"`
}

type DatabaseConfig struct {
	DSN             string        `yaml:"dsn"`
	MaxOpenConns    int           `yaml:"max_open_conns"`
	MaxIdleConns    int           `yaml:"max_idle_conns"`
	ConnMaxLifetime time.Duration `yaml:"conn_max_lifetime"`
}

type RedisConfig struct {
	Addr     string `yaml:"addr"`
	Password string `yaml:"password"`
	DB       int    `yaml:"db"`
	Enabled  bool   `yaml:"enabled"`
}

type KafkaConfig struct {
	Enabled       bool          `yaml:"enabled"`
	Brokers       []string      `yaml:"brokers"`
	Topic         string        `yaml:"topic"`
	RelayInterval time.Duration `yaml:"relay_interval"`
	BatchSize     int           `yaml:"batch_size"`
	LeaseDuration time.Duration `yaml:"lease_duration"`
	MaxAttempts   int           `yaml:"max_attempts"`
}

type EmailConfig struct {
	Enabled     bool   `yaml:"enabled"`
	SMTPHost    string `yaml:"smtp_host"`
	SMTPPort    int    `yaml:"smtp_port"`
	FromAddress string `yaml:"from_address"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
	BaseURL     string `yaml:"base_url"`
}

type CryptoConfig struct {
	KeyDir                string         `yaml:"key_dir"`
	SigningAlgorithm      string         `yaml:"signing_algorithm"`
	KeyGracePeriod        time.Duration  `yaml:"key_grace_period"`
	TokenHMACKeyHex       string         `yaml:"token_hmac_key_hex"`
	KeyEncryptionKeyHex   string         `yaml:"key_encryption_key_hex"`
	MFAEncryptionKeyHex   string         `yaml:"mfa_encryption_key_hex"`
	MFAKeyVersion         int            `yaml:"mfa_key_version"`
	PreviousMFAKeys       map[int]string `yaml:"previous_mfa_keys"`
	StateEncryptionKeyHex string         `yaml:"state_encryption_key_hex"`
	StateKeyVersion       int            `yaml:"state_key_version"`
	PreviousStateKeys     map[int]string `yaml:"previous_state_keys"`
	Argon2MaxConcurrency  int            `yaml:"argon2_max_concurrency"`
	Argon2                Argon2Config   `yaml:"argon2"`
}

type Argon2Config struct {
	MemoryKiB   uint32 `yaml:"memory_kib"`
	Iterations  uint32 `yaml:"iterations"`
	Parallelism uint8  `yaml:"parallelism"`
	SaltLength  uint32 `yaml:"salt_length"`
	KeyLength   uint32 `yaml:"key_length"`
}

type TokensConfig struct {
	AccessTokenTTL  time.Duration `yaml:"access_token_ttl"`
	RefreshTokenTTL time.Duration `yaml:"refresh_token_ttl"`
	SessionTTL      time.Duration `yaml:"session_ttl"`
}

type MFAConfig struct {
	IssuerName           string        `yaml:"issuer_name"`
	ChallengeTTL         time.Duration `yaml:"challenge_ttl"`
	ChallengeMaxAttempts int           `yaml:"challenge_max_attempts"`
	RecoveryCodeCount    int           `yaml:"recovery_code_count"`
	TOTPPeriod           time.Duration `yaml:"totp_period"`
	TOTPValidityWindow   time.Duration `yaml:"totp_validity_window"`
}

type RecoveryConfig struct {
	ResetTokenTTL  time.Duration `yaml:"reset_token_ttl"`
	EmailVerifyTTL time.Duration `yaml:"email_verify_ttl"`
}

type SocialConfig struct {
	StateTTL  time.Duration          `yaml:"state_ttl"`
	Providers []SocialProviderConfig `yaml:"providers"`
}

type SocialProviderConfig struct {
	Name         string   `yaml:"name"`
	IssuerURL    string   `yaml:"issuer_url"`
	AuthURL      string   `yaml:"auth_url"`
	TokenURL     string   `yaml:"token_url"`
	UserInfoURL  string   `yaml:"userinfo_url"`
	JWKSURL      string   `yaml:"jwks_url"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	RedirectURL  string   `yaml:"redirect_url"`
	Scopes       []string `yaml:"scopes"`
}

type RegistrationConfig struct {
	Mode            string        `yaml:"mode"`
	RateLimitMax    int           `yaml:"rate_limit_max"`
	RateLimitWindow time.Duration `yaml:"rate_limit_window"`
	InviteTTL       time.Duration `yaml:"invite_ttl"`
}

type RateLimitConfig struct {
	LoginMaxAttempts        int           `yaml:"login_max_attempts"`
	LoginAccountMaxAttempts int           `yaml:"login_account_max_attempts"`
	LoginIPMaxAttempts      int           `yaml:"login_ip_max_attempts"`
	LoginWindow             time.Duration `yaml:"login_window"`
	AccountLockoutDuration  time.Duration `yaml:"account_lockout_duration"`
	AdminMaxAttempts        int           `yaml:"admin_max_attempts"`
	AdminWindow             time.Duration `yaml:"admin_window"`
}

type AdminConfig struct {
	Address                string        `yaml:"address"`
	TLS                    TLSConfig     `yaml:"tls"`
	BootstrapAdminSecret   string        `yaml:"bootstrap_admin_secret"`
	DisableBootstrapSecret bool          `yaml:"disable_bootstrap_secret"`
	StepUpMaxAge           time.Duration `yaml:"step_up_max_age"`
	RequireDualControl     bool          `yaml:"require_dual_control"`
}

type WebAuthnConfig struct {
	RPID                    string   `yaml:"rp_id"`
	RPName                  string   `yaml:"rp_name"`
	AllowedOrigins          []string `yaml:"allowed_origins"`
	RequireUserVerification bool     `yaml:"require_user_verification"`
}

type PATConfig struct {
	MaxTTL time.Duration `yaml:"max_ttl"`
}

type MaintenanceConfig struct {
	SweepInterval    time.Duration `yaml:"sweep_interval"`
	AttemptRetention time.Duration `yaml:"attempt_retention"`
}

// Default returns safe baseline configuration values for local development and tests.
func Default() Config {
	return Config{
		Environment: EnvDev,
		Server: ServerConfig{
			Address:         ":8080",
			ReadTimeout:     10 * time.Second,
			WriteTimeout:    15 * time.Second,
			IdleTimeout:     60 * time.Second,
			ShutdownTimeout: 15 * time.Second,
			MaxHeaderBytes:  1 << 20, // 1 MiB
		},
		Issuer: "https://identity.internal",
		Database: DatabaseConfig{
			MaxOpenConns:    25,
			MaxIdleConns:    5,
			ConnMaxLifetime: 30 * time.Minute,
		},
		Redis: RedisConfig{
			Addr:    "localhost:6379",
			Enabled: false,
		},
		Kafka: KafkaConfig{
			Enabled:       false,
			Brokers:       []string{"localhost:9092"},
			Topic:         "identity.events",
			RelayInterval: 2 * time.Second,
			BatchSize:     50,
			LeaseDuration: 30 * time.Second,
			MaxAttempts:   10,
		},
		Email: EmailConfig{
			Enabled:     false,
			SMTPHost:    "localhost",
			SMTPPort:    587,
			FromAddress: "noreply@identity.internal",
			BaseURL:     "https://identity.internal",
		},
		Crypto: CryptoConfig{
			KeyDir:                "./keys",
			SigningAlgorithm:      "RS256",
			KeyGracePeriod:        24 * time.Hour,
			TokenHMACKeyHex:       defaultTokenHMACKeyHex,
			KeyEncryptionKeyHex:   defaultKeyEncryptionKeyHex,
			MFAEncryptionKeyHex:   defaultMFAEncryptionKeyHex,
			MFAKeyVersion:         1,
			StateEncryptionKeyHex: defaultStateEncryptionKeyHex,
			StateKeyVersion:       1,
			Argon2MaxConcurrency:  8,
			Argon2: Argon2Config{
				MemoryKiB:   65536,
				Iterations:  3,
				Parallelism: 2,
				SaltLength:  16,
				KeyLength:   32,
			},
		},
		Tokens: TokensConfig{
			AccessTokenTTL:  10 * time.Minute,
			RefreshTokenTTL: 30 * 24 * time.Hour,
			SessionTTL:      30 * 24 * time.Hour,
		},
		MFA: MFAConfig{
			IssuerName:           "Organization Identity",
			ChallengeTTL:         5 * time.Minute,
			ChallengeMaxAttempts: 5,
			RecoveryCodeCount:    8,
			TOTPPeriod:           30 * time.Second,
			TOTPValidityWindow:   5 * time.Minute,
		},
		Recovery: RecoveryConfig{
			ResetTokenTTL:  15 * time.Minute,
			EmailVerifyTTL: 24 * time.Hour,
		},
		Social: SocialConfig{
			StateTTL: 10 * time.Minute,
		},
		Registration: RegistrationConfig{
			Mode:            RegistrationAdminOnly,
			RateLimitMax:    10,
			RateLimitWindow: time.Hour,
			InviteTTL:       72 * time.Hour,
		},
		RateLimit: RateLimitConfig{
			LoginMaxAttempts:        5,
			LoginAccountMaxAttempts: 10,
			LoginIPMaxAttempts:      30,
			LoginWindow:             15 * time.Minute,
			AccountLockoutDuration:  5 * time.Minute,
			AdminMaxAttempts:        60,
			AdminWindow:             time.Minute,
		},
		Admin: AdminConfig{
			Address:              "127.0.0.1:8081",
			BootstrapAdminSecret: defaultBootstrapAdmin,
			StepUpMaxAge:         5 * time.Minute,
		},
		WebAuthn: WebAuthnConfig{
			RPID:           "identity.internal",
			RPName:         "Organization Identity",
			AllowedOrigins: []string{"https://identity.internal", "http://localhost:8080"},
		},
		PAT: PATConfig{
			MaxTTL: 90 * 24 * time.Hour,
		},
		Maintenance: MaintenanceConfig{
			SweepInterval:    15 * time.Minute,
			AttemptRetention: 90 * 24 * time.Hour,
		},
	}
}

// Load reads configuration from a YAML file (if path is non-empty) and applies environment overrides.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	applyEnv(&cfg)
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("IAM_ENVIRONMENT"); v != "" {
		cfg.Environment = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("IAM_SERVER_ADDR"); v != "" {
		cfg.Server.Address = v
	}
	if v := os.Getenv("IAM_ADMIN_ADDR"); v != "" {
		cfg.Admin.Address = v
	}
	if v := os.Getenv("IAM_TRUSTED_PROXIES"); v != "" {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		cfg.Server.TrustedProxies = out
	}
	if v := os.Getenv("IAM_TLS_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Server.TLS.Enabled = b
		}
	}
	if v := os.Getenv("IAM_TLS_CERT_FILE"); v != "" {
		cfg.Server.TLS.CertFile = v
	}
	if v := os.Getenv("IAM_TLS_KEY_FILE"); v != "" {
		cfg.Server.TLS.KeyFile = v
	}
	if v := os.Getenv("IAM_ADMIN_TLS_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Admin.TLS.Enabled = b
		}
	}
	if v := os.Getenv("IAM_ADMIN_TLS_CERT_FILE"); v != "" {
		cfg.Admin.TLS.CertFile = v
	}
	if v := os.Getenv("IAM_ADMIN_TLS_KEY_FILE"); v != "" {
		cfg.Admin.TLS.KeyFile = v
	}
	if v := os.Getenv("IAM_ADMIN_TLS_CLIENT_CA_FILE"); v != "" {
		cfg.Admin.TLS.ClientCAFile = v
	}
	if v := os.Getenv("IAM_ISSUER"); v != "" {
		cfg.Issuer = v
	}
	if v := os.Getenv("IAM_DATABASE_DSN"); v != "" {
		cfg.Database.DSN = v
	}
	if v := os.Getenv("IAM_REDIS_ADDR"); v != "" {
		cfg.Redis.Addr = v
	}
	if v := os.Getenv("IAM_REDIS_PASSWORD"); v != "" {
		cfg.Redis.Password = v
	}
	if v := os.Getenv("IAM_REDIS_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Redis.Enabled = b
		}
	}
	if v := os.Getenv("IAM_KAFKA_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Kafka.Enabled = b
		}
	}
	if v := os.Getenv("IAM_KAFKA_BROKERS"); v != "" {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		cfg.Kafka.Brokers = out
	}
	if v := os.Getenv("IAM_KAFKA_TOPIC"); v != "" {
		cfg.Kafka.Topic = v
	}
	if v := os.Getenv("IAM_EMAIL_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Email.Enabled = b
		}
	}
	if v := os.Getenv("IAM_SMTP_HOST"); v != "" {
		cfg.Email.SMTPHost = v
	}
	if v := os.Getenv("IAM_SMTP_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.Email.SMTPPort = p
		}
	}
	if v := os.Getenv("IAM_EMAIL_FROM"); v != "" {
		cfg.Email.FromAddress = v
	}
	if v := os.Getenv("IAM_SMTP_USERNAME"); v != "" {
		cfg.Email.Username = v
	}
	if v := os.Getenv("IAM_SMTP_PASSWORD"); v != "" {
		cfg.Email.Password = v
	}
	if v := os.Getenv("IAM_EMAIL_BASE_URL"); v != "" {
		cfg.Email.BaseURL = v
	}
	if v := os.Getenv("IAM_KEY_DIR"); v != "" {
		cfg.Crypto.KeyDir = v
	}
	if v := os.Getenv("IAM_SIGNING_ALGORITHM"); v != "" {
		cfg.Crypto.SigningAlgorithm = v
	}
	if v := os.Getenv("IAM_TOKEN_HMAC_KEY"); v != "" {
		cfg.Crypto.TokenHMACKeyHex = v
	}
	if v := os.Getenv("IAM_KEY_ENCRYPTION_KEY"); v != "" {
		cfg.Crypto.KeyEncryptionKeyHex = v
	}
	if v := os.Getenv("IAM_MFA_ENCRYPTION_KEY"); v != "" {
		cfg.Crypto.MFAEncryptionKeyHex = v
	}
	if v := os.Getenv("IAM_MFA_KEY_VERSION"); v != "" {
		if ver, err := strconv.Atoi(v); err == nil {
			cfg.Crypto.MFAKeyVersion = ver
		}
	}
	if v := os.Getenv("IAM_STATE_ENCRYPTION_KEY"); v != "" {
		cfg.Crypto.StateEncryptionKeyHex = v
	}
	if v := os.Getenv("IAM_STATE_KEY_VERSION"); v != "" {
		if ver, err := strconv.Atoi(v); err == nil {
			cfg.Crypto.StateKeyVersion = ver
		}
	}
	if v := os.Getenv("IAM_REGISTRATION_MODE"); v != "" {
		cfg.Registration.Mode = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("IAM_BOOTSTRAP_ADMIN_SECRET"); v != "" {
		cfg.Admin.BootstrapAdminSecret = v
	}
	if v := os.Getenv("IAM_DISABLE_BOOTSTRAP_SECRET"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Admin.DisableBootstrapSecret = b
		}
	}
	if v := os.Getenv("IAM_ADMIN_REQUIRE_DUAL_CONTROL"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Admin.RequireDualControl = b
		}
	}
	if v := os.Getenv("IAM_WEBAUTHN_RP_ID"); v != "" {
		cfg.WebAuthn.RPID = strings.TrimSpace(v)
	}
	if v := os.Getenv("IAM_WEBAUTHN_RP_NAME"); v != "" {
		cfg.WebAuthn.RPName = strings.TrimSpace(v)
	}
	if v := os.Getenv("IAM_WEBAUTHN_ORIGINS"); v != "" {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if tr := strings.TrimSpace(p); tr != "" {
				out = append(out, tr)
			}
		}
		cfg.WebAuthn.AllowedOrigins = out
	}
	if v := os.Getenv("IAM_CORS_ALLOWED_ORIGINS"); v != "" {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if tr := strings.TrimSpace(p); tr != "" {
				out = append(out, tr)
			}
		}
		cfg.CORS.AllowedOrigins = out
	}
	if v := os.Getenv("IAM_CORS_ALLOW_CREDENTIALS"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.CORS.AllowCredentials = b
		}
	}
}

// Validate checks essential invariants and enforces fail-closed security defaults in prod.
func (c Config) Validate() error {
	env := strings.ToLower(strings.TrimSpace(c.Environment))
	if env == "" {
		env = EnvDev
	}
	if env != EnvDev && env != EnvProd {
		return fmt.Errorf("unsupported environment %q (must be 'dev' or 'prod')", c.Environment)
	}
	if c.Issuer == "" {
		return fmt.Errorf("issuer must not be empty")
	}
	if c.Crypto.SigningAlgorithm != "RS256" && c.Crypto.SigningAlgorithm != "ES256" {
		return fmt.Errorf("unsupported signing_algorithm %q (must be RS256 or ES256)", c.Crypto.SigningAlgorithm)
	}

	regMode := strings.ToLower(strings.TrimSpace(c.Registration.Mode))
	if regMode == "" {
		regMode = RegistrationAdminOnly
	}
	if regMode != RegistrationAdminOnly && regMode != RegistrationInvite && regMode != RegistrationOpen {
		return fmt.Errorf("unsupported registration.mode %q (must be admin_only, invite, or open)", c.Registration.Mode)
	}

	hmacBytes, err := hex.DecodeString(c.Crypto.TokenHMACKeyHex)
	if err != nil || len(hmacBytes) < 32 {
		return fmt.Errorf("token_hmac_key_hex must be valid hex representing at least 32 bytes")
	}
	kekBytes, err := hex.DecodeString(c.Crypto.KeyEncryptionKeyHex)
	if err != nil || len(kekBytes) != 32 {
		return fmt.Errorf("key_encryption_key_hex must be valid hex representing exactly 32 bytes (AES-256)")
	}
	mfaKekBytes, err := hex.DecodeString(c.Crypto.MFAEncryptionKeyHex)
	if err != nil || len(mfaKekBytes) != 32 {
		return fmt.Errorf("mfa_encryption_key_hex must be valid hex representing exactly 32 bytes (AES-256)")
	}
	if strings.EqualFold(c.Crypto.MFAEncryptionKeyHex, c.Crypto.KeyEncryptionKeyHex) {
		return fmt.Errorf("mfa_encryption_key_hex must be distinct from key_encryption_key_hex")
	}
	if c.Crypto.MFAKeyVersion <= 0 {
		return fmt.Errorf("mfa_key_version must be positive")
	}
	stateKekBytes, err := hex.DecodeString(c.Crypto.StateEncryptionKeyHex)
	if err != nil || len(stateKekBytes) != 32 {
		return fmt.Errorf("state_encryption_key_hex must be valid hex representing exactly 32 bytes (AES-256)")
	}
	if strings.EqualFold(c.Crypto.StateEncryptionKeyHex, c.Crypto.KeyEncryptionKeyHex) ||
		strings.EqualFold(c.Crypto.StateEncryptionKeyHex, c.Crypto.MFAEncryptionKeyHex) {
		return fmt.Errorf("state_encryption_key_hex must be distinct from key_encryption_key_hex and mfa_encryption_key_hex")
	}
	if c.Crypto.StateKeyVersion <= 0 {
		return fmt.Errorf("state_key_version must be positive")
	}
	if c.MFA.TOTPPeriod <= 0 {
		return fmt.Errorf("mfa.totp_period must be positive")
	}
	if c.MFA.TOTPValidityWindow < c.MFA.TOTPPeriod {
		return fmt.Errorf("mfa.totp_validity_window must be at least mfa.totp_period")
	}

	for _, cidr := range c.Server.TrustedProxies {
		if _, err := parseTrustedEntry(cidr); err != nil {
			return fmt.Errorf("invalid trusted_proxies entry %q: %w", cidr, err)
		}
	}
	for _, rawOrigin := range c.CORS.AllowedOrigins {
		if err := validateCORSOrigin(rawOrigin, env == EnvProd); err != nil {
			return err
		}
	}
	if c.CORS.AllowCredentials && len(c.CORS.AllowedOrigins) == 0 {
		return fmt.Errorf("cors.allow_credentials requires explicit cors.allowed_origins")
	}

	if c.Tokens.AccessTokenTTL <= 0 || c.Tokens.RefreshTokenTTL <= 0 || c.Tokens.SessionTTL <= 0 {
		return fmt.Errorf("token and session TTLs must be positive")
	}
	if c.Server.TLS.Enabled && (c.Server.TLS.CertFile == "" || c.Server.TLS.KeyFile == "") {
		return fmt.Errorf("server tls cert_file and key_file are required when tls is enabled")
	}
	if c.Admin.TLS.Enabled && (c.Admin.TLS.CertFile == "" || c.Admin.TLS.KeyFile == "") {
		return fmt.Errorf("admin tls cert_file and key_file are required when admin tls is enabled")
	}
	if c.Admin.Address == "" || c.Admin.Address == c.Server.Address {
		return fmt.Errorf("admin.address must be non-empty and distinct from server.address")
	}
	if c.Kafka.Enabled && (len(c.Kafka.Brokers) == 0 || c.Kafka.Topic == "") {
		return fmt.Errorf("kafka brokers and topic are required when kafka is enabled")
	}
	if c.Email.Enabled && (c.Email.SMTPHost == "" || c.Email.SMTPPort <= 0 || c.Email.FromAddress == "") {
		return fmt.Errorf("email smtp_host, smtp_port, and from_address are required when email is enabled")
	}

	if env == EnvProd {
		if c.Crypto.TokenHMACKeyHex == defaultTokenHMACKeyHex {
			return fmt.Errorf("prod fail-closed: default token_hmac_key_hex is forbidden in prod")
		}
		if c.Crypto.KeyEncryptionKeyHex == defaultKeyEncryptionKeyHex {
			return fmt.Errorf("prod fail-closed: default key_encryption_key_hex is forbidden in prod")
		}
		if c.Crypto.MFAEncryptionKeyHex == defaultMFAEncryptionKeyHex {
			return fmt.Errorf("prod fail-closed: default mfa_encryption_key_hex is forbidden in prod")
		}
		if c.Crypto.StateEncryptionKeyHex == defaultStateEncryptionKeyHex {
			return fmt.Errorf("prod fail-closed: default state_encryption_key_hex is forbidden in prod")
		}
		if !c.Admin.DisableBootstrapSecret {
			if c.Admin.BootstrapAdminSecret == "" || c.Admin.BootstrapAdminSecret == defaultBootstrapAdmin || len(c.Admin.BootstrapAdminSecret) < 24 {
				return fmt.Errorf("prod fail-closed: bootstrap_admin_secret must be non-default and at least 24 characters in prod unless disable_bootstrap_secret is true")
			}
		} else if c.Admin.BootstrapAdminSecret == defaultBootstrapAdmin {
			return fmt.Errorf("prod fail-closed: clear default bootstrap_admin_secret when disable_bootstrap_secret is true")
		}
		if !c.Server.TLS.Enabled {
			return fmt.Errorf("prod fail-closed: server.tls.enabled must be true in prod")
		}
		if !c.Admin.TLS.Enabled {
			return fmt.Errorf("prod fail-closed: admin.tls.enabled must be true in prod")
		}
		if !c.Redis.Enabled {
			return fmt.Errorf("prod fail-closed: redis.enabled must be true in prod")
		}
		if c.Database.DSN == "" {
			return fmt.Errorf("prod fail-closed: database.dsn must be configured in prod")
		}
		if strings.Contains(strings.ToLower(c.Database.DSN), "sslmode=disable") {
			return fmt.Errorf("prod fail-closed: database.dsn must not use sslmode=disable in prod (use sslmode=require or verify-full)")
		}
		if regMode == RegistrationOpen {
			return fmt.Errorf("prod fail-closed: registration.mode 'open' is forbidden in prod (use admin_only or invite)")
		}
	}
	return nil
}

func parseTrustedEntry(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	if strings.Contains(entry, "/") {
		return netip.ParsePrefix(entry)
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func validateCORSOrigin(raw string, prod bool) error {
	origin := strings.TrimSpace(raw)
	if origin == "" || strings.Contains(origin, "*") {
		return fmt.Errorf("invalid cors.allowed_origins entry %q (wildcards and empty origins are forbidden)", raw)
	}
	u, err := url.Parse(origin)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid cors.allowed_origins entry %q (must be scheme://host[:port])", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported cors.allowed_origins scheme in %q", raw)
	}
	if prod && scheme != "https" {
		return fmt.Errorf("prod fail-closed: cors.allowed_origins %q must use https in prod", raw)
	}
	return nil
}
