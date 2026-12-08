package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/org/identity-service/internal/authentication"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/httpapi"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/mfa"
	"github.com/org/identity-service/internal/notifications"
	"github.com/org/identity-service/internal/pats"
	"github.com/org/identity-service/internal/rbac"
	"github.com/org/identity-service/internal/recovery"
	"github.com/org/identity-service/internal/sessions"
	"github.com/org/identity-service/internal/social"
	"github.com/org/identity-service/internal/store/memory"
	"github.com/org/identity-service/internal/store/postgres"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/internal/users"
	"github.com/org/identity-service/internal/webauthn"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/middleware"
	"github.com/org/identity-service/pkg/observability"
)

func main() {
	defaultCfgPath := os.Getenv("IAM_CONFIG_PATH")
	cfgPath := flag.String("config", defaultCfgPath, "path to YAML configuration file")
	inMemory := flag.Bool("in-memory", os.Getenv("IAM_STORAGE") == "memory", "use in-memory store instead of PostgreSQL")
	flag.Parse()

	logger := observability.NewLogger()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	if cfg.Environment == config.EnvProd && *inMemory {
		logger.Error("in-memory store is forbidden in prod environment")
		os.Exit(1)
	}

	proxyResolver, err := middleware.NewTrustedProxyResolver(cfg.Server.TrustedProxies)
	if err != nil {
		logger.Error("failed to initialize trusted proxy resolver", "err", err)
		os.Exit(1)
	}

	var store identity.Store
	if *inMemory || cfg.Database.DSN == "" {
		logger.Warn("starting with in-memory identity store (development mode)")
		store = memory.NewStore()
	} else {
		pg, err := postgres.Open(cfg.Database.DSN, cfg.Database.MaxOpenConns, cfg.Database.MaxIdleConns, cfg.Database.ConnMaxLifetime)
		if err != nil {
			logger.Error("failed to connect to PostgreSQL", "err", err)
			os.Exit(1)
		}
		defer pg.Close()

		migCtx, migCancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := pg.RunMigrations(migCtx); err != nil {
			migCancel()
			logger.Error("failed to apply database migrations", "err", err)
			os.Exit(1)
		}
		migCancel()
		store = pg
	}

	var rl cache.RateLimiter
	var lockouts cache.LockoutStore
	var cc cache.ClientCache
	var revCache cache.RevocationCache
	var chCache cache.ChallengeCache
	var redisPing func(ctx context.Context) error

	if cfg.Redis.Enabled {
		rs, err := cache.NewRedisStore(cfg.Redis.Addr, cfg.Redis.Password, cfg.Redis.DB)
		if err != nil {
			logger.Error("failed to connect to Redis", "err", err)
			os.Exit(1)
		}
		defer rs.Close()
		resilient := cache.NewResilientLimiter(rs, rs, logger)
		rl = resilient
		lockouts = resilient
		cc = rs
		revCache = rs
		chCache = rs
		redisPing = rs.Ping
	} else {
		mc := cache.NewMemoryCache()
		rl = mc
		lockouts = mc
		cc = mc
		revCache = mc
		chCache = mc
	}

	keyManager, err := jwt.NewKeyManager(cfg.Crypto.KeyDir, cfg.Crypto.SigningAlgorithm, cfg.Crypto.KeyGracePeriod, cfg.Crypto.KeyEncryptionKeyHex)
	if err != nil {
		logger.Error("failed to initialize signing key manager", "err", err)
		os.Exit(1)
	}
	keyManager.SetSyncCallback(func(meta jwt.SigningKeyMetadata) {
		if err := store.UpsertSigningKeyMetadata(context.Background(), meta); err != nil {
			logger.Warn("failed to sync public key metadata", "kid", meta.KID, "err", err)
		}
	})

	tokenHasher, err := cryptography.NewTokenHasher(cfg.Crypto.TokenHMACKeyHex)
	if err != nil {
		logger.Error("failed to initialize token hasher", "err", err)
		os.Exit(1)
	}
	mfaCipher, err := cryptography.NewVersionedEnvelopeCipher(cfg.Crypto.MFAKeyVersion, cfg.Crypto.MFAEncryptionKeyHex, cfg.Crypto.PreviousMFAKeys)
	if err != nil {
		logger.Error("failed to initialize MFA envelope cipher", "err", err)
		os.Exit(1)
	}
	stateCipher, err := cryptography.NewVersionedEnvelopeCipher(cfg.Crypto.StateKeyVersion, cfg.Crypto.StateEncryptionKeyHex, cfg.Crypto.PreviousStateKeys)
	if err != nil {
		logger.Error("failed to initialize social state envelope cipher", "err", err)
		os.Exit(1)
	}
	passwordHasher := cryptography.NewPasswordHasher(cryptography.Argon2Params{
		MemoryKiB:      cfg.Crypto.Argon2.MemoryKiB,
		Iterations:     cfg.Crypto.Argon2.Iterations,
		Parallelism:    cfg.Crypto.Argon2.Parallelism,
		SaltLength:     cfg.Crypto.Argon2.SaltLength,
		KeyLength:      cfg.Crypto.Argon2.KeyLength,
		MaxConcurrency: cfg.Crypto.Argon2MaxConcurrency,
	})

	jwtSvc := jwt.NewTokenService(cfg.Issuer, keyManager)
	clientSvc := clients.NewService(store, cc, rl, tokenHasher)
	clientSvc.SetRevocationCache(revCache)
	userSvc := users.NewService(store, passwordHasher, tokenHasher, revCache, cfg.Tokens.AccessTokenTTL)
	sessionSvc := sessions.NewService(store, revCache, cfg.Tokens.SessionTTL, cfg.Tokens.AccessTokenTTL)
	tokenSvc := tokens.NewService(store, revCache, jwtSvc, tokenHasher, cfg.Tokens.AccessTokenTTL, cfg.Tokens.RefreshTokenTTL)
	mfaSvc := mfa.NewService(store, revCache, mfaCipher, tokenHasher, cfg.MFA.IssuerName, cfg.MFA.RecoveryCodeCount, cfg.Tokens.SessionTTL, cfg.Tokens.AccessTokenTTL, cfg.MFA.TOTPPeriod, cfg.MFA.TOTPValidityWindow)
	recoverySvc := recovery.NewService(store, passwordHasher, tokenHasher, rl, revCache, cfg.Recovery.ResetTokenTTL, cfg.Recovery.EmailVerifyTTL, cfg.Tokens.SessionTTL, cfg.Tokens.AccessTokenTTL)

	var emailSender notifications.EmailSender
	if cfg.Email.Enabled {
		emailSender = notifications.NewSMTPEmailSender(cfg.Email.SMTPHost, cfg.Email.SMTPPort, cfg.Email.FromAddress, cfg.Email.Username, cfg.Email.Password, cfg.Email.BaseURL)
	} else {
		emailSender = notifications.NewLogEmailSender(logger, cfg.Email.BaseURL)
	}
	userSvc.SetEmailSender(emailSender)
	recoverySvc.SetEmailSender(emailSender)
	rbacSvc := rbac.NewService(store, revCache, cfg.Tokens.AccessTokenTTL)
	socialReg := social.NewRegistry(cfg.Social.Providers)
	if err := socialReg.SyncToStore(context.Background(), store); err != nil {
		logger.Error("failed to sync social identity providers", "err", err)
		os.Exit(1)
	}

	authSvc, err := authentication.NewService(
		store,
		clientSvc,
		sessionSvc,
		tokenSvc,
		mfaSvc,
		socialReg,
		passwordHasher,
		tokenHasher,
		stateCipher,
		rl,
		lockouts,
		chCache,
		authentication.RateLimitPolicy{
			PairMaxAttempts:    cfg.RateLimit.LoginMaxAttempts,
			AccountMaxAttempts: cfg.RateLimit.LoginAccountMaxAttempts,
			IPMaxAttempts:      cfg.RateLimit.LoginIPMaxAttempts,
			Window:             cfg.RateLimit.LoginWindow,
			LockoutDuration:    cfg.RateLimit.AccountLockoutDuration,
		},
		authentication.Phase2Policy{
			MFAChallengeTTL:         cfg.MFA.ChallengeTTL,
			MFAChallengeMaxAttempts: cfg.MFA.ChallengeMaxAttempts,
			SocialStateTTL:          cfg.Social.StateTTL,
		},
	)
	if err != nil {
		logger.Error("failed to initialize authentication service", "err", err)
		os.Exit(1)
	}

	apiServer := httpapi.NewServer(
		logger,
		store,
		rl,
		authSvc,
		userSvc,
		clientSvc,
		sessionSvc,
		tokenSvc,
		mfaSvc,
		recoverySvc,
		keyManager,
		proxyResolver,
		httpapi.ServerOptions{
			TLSEnabled:          cfg.Server.TLS.Enabled,
			AdminTLSEnabled:     cfg.Admin.TLS.Enabled,
			RegistrationMode:    cfg.Registration.Mode,
			RegRateLimitMax:     cfg.Registration.RateLimitMax,
			RegRateLimitWindow:  cfg.Registration.RateLimitWindow,
			InviteTTL:           cfg.Registration.InviteTTL,
			AdminMaxAttempts:    cfg.RateLimit.AdminMaxAttempts,
			AdminWindow:         cfg.RateLimit.AdminWindow,
			AdminSecret:            cfg.Admin.BootstrapAdminSecret,
			DisableBootstrapSecret: cfg.Admin.DisableBootstrapSecret,
			AdminStepUpMaxAge:      cfg.Admin.StepUpMaxAge,
			RequireDualControl:     cfg.Admin.RequireDualControl,
			CORSAllowedOrigins:     cfg.CORS.AllowedOrigins,
			CORSAllowCredentials:   cfg.CORS.AllowCredentials,
			ReadinessCheckRedis:    redisPing,
		},
	)
	apiServer.SetRBACService(rbacSvc)
	apiServer.SetPATService(pats.NewService(store, tokenHasher, cfg.PAT.MaxTTL))
	apiServer.SetWebAuthnService(webauthn.NewService(store, clientSvc, sessionSvc, tokenSvc, tokenHasher, chCache, webauthn.Config{
		RPID:                    cfg.WebAuthn.RPID,
		RPName:                  cfg.WebAuthn.RPName,
		AllowedOrigins:          cfg.WebAuthn.AllowedOrigins,
		RequireUserVerification: cfg.WebAuthn.RequireUserVerification,
	}))

	maxHeaderBytes := cfg.Server.MaxHeaderBytes
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = 1 << 20
	}

	publicTLSConfig, err := buildTLSConfig(cfg.Server.TLS)
	if err != nil {
		logger.Error("failed to configure public TLS", "err", err)
		os.Exit(1)
	}
	publicSrv := &http.Server{
		Addr:           cfg.Server.Address,
		Handler:        apiServer.Handler(),
		ReadTimeout:    cfg.Server.ReadTimeout,
		WriteTimeout:   cfg.Server.WriteTimeout,
		IdleTimeout:    cfg.Server.IdleTimeout,
		MaxHeaderBytes: maxHeaderBytes,
		TLSConfig:      publicTLSConfig,
	}

	adminTLSConfig, err := buildTLSConfig(cfg.Admin.TLS)
	if err != nil {
		logger.Error("failed to configure admin TLS/mTLS", "err", err)
		os.Exit(1)
	}
	adminSrv := &http.Server{
		Addr:           cfg.Admin.Address,
		Handler:        apiServer.AdminHandler(),
		ReadTimeout:    cfg.Server.ReadTimeout,
		WriteTimeout:   cfg.Server.WriteTimeout,
		IdleTimeout:    cfg.Server.IdleTimeout,
		MaxHeaderBytes: maxHeaderBytes,
		TLSConfig:      adminTLSConfig,
	}

	maintCtx, maintCancel := context.WithCancel(context.Background())
	defer maintCancel()
	if cfg.Maintenance.SweepInterval > 0 {
		go func() {
			ticker := time.NewTicker(cfg.Maintenance.SweepInterval)
			defer ticker.Stop()
			for {
				select {
				case <-maintCtx.Done():
					return
				case <-ticker.C:
					if retired := keyManager.RetireExpiredKeys(); retired > 0 {
						logger.Info("retired_expired_signing_keys", "count", retired)
					}
					cleanCtx, cancel := context.WithTimeout(maintCtx, 15*time.Second)
					if err := store.CleanupExpiredRecords(cleanCtx, cfg.Maintenance.AttemptRetention); err != nil {
						logger.Warn("cleanup_expired_records_failed", "err", err)
					}
					cancel()
				}
			}
		}()
	}

	go func() {
		logger.Info("identity-service public listener starting", "addr", cfg.Server.Address, "env", cfg.Environment, "tls", cfg.Server.TLS.Enabled, "registration_mode", cfg.Registration.Mode, "issuer", cfg.Issuer)
		var serveErr error
		if cfg.Server.TLS.Enabled {
			serveErr = publicSrv.ListenAndServeTLS(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
		} else {
			serveErr = publicSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("public http server error", "err", serveErr)
			os.Exit(1)
		}
	}()

	go func() {
		logger.Info("identity-service admin listener starting", "addr", cfg.Admin.Address, "tls", cfg.Admin.TLS.Enabled, "mtls", cfg.Admin.TLS.ClientCAFile != "")
		var serveErr error
		if cfg.Admin.TLS.Enabled {
			serveErr = adminSrv.ListenAndServeTLS(cfg.Admin.TLS.CertFile, cfg.Admin.TLS.KeyFile)
		} else {
			serveErr = adminSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("admin http server error", "err", serveErr)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	logger.Info("shutting down identity-service")
	maintCancel()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancel()
	_ = publicSrv.Shutdown(ctx)
	_ = adminSrv.Shutdown(ctx)
}

func buildTLSConfig(tlsCfg config.TLSConfig) (*tls.Config, error) {
	if !tlsCfg.Enabled {
		return nil, nil
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
	if tlsCfg.ClientCAFile != "" {
		caPEM, err := os.ReadFile(tlsCfg.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("parse client CA PEM: no certificates found")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}
