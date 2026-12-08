package webauthn

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/sessions"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/pkg/cryptography"
)

type Config struct {
	RPID                    string
	RPName                  string
	AllowedOrigins          []string
	RequireUserVerification bool
}

type RegistrationOptions struct {
	Challenge string           `json:"challenge"`
	RP        RPInfo           `json:"rp"`
	User      RPUserInfo       `json:"user"`
	TimeoutMS int              `json:"timeout"`
	PubKeyAlgs []PubKeyAlgParam `json:"pubKeyCredParams"`
}

type RPInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type RPUserInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

type PubKeyAlgParam struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

type LoginOptions struct {
	Challenge        string                `json:"challenge"`
	RPID             string                `json:"rpId"`
	TimeoutMS        int                   `json:"timeout"`
	AllowCredentials []AllowCredentialItem `json:"allowCredentials,omitempty"`
	UserVerification string                `json:"userVerification"`
}

type AllowCredentialItem struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

type Service struct {
	store       identity.Store
	clients     *clients.Service
	sessions    *sessions.Service
	tokens      *tokens.Service
	tokenHasher *cryptography.TokenHasher
	chCache     cache.ChallengeCache
	cfg         Config
}

func NewService(
	store identity.Store,
	clientSvc *clients.Service,
	sessionSvc *sessions.Service,
	tokenSvc *tokens.Service,
	tokenHasher *cryptography.TokenHasher,
	chCache cache.ChallengeCache,
	cfg Config,
) *Service {
	if cfg.RPID == "" {
		cfg.RPID = "identity.internal"
	}
	if cfg.RPName == "" {
		cfg.RPName = "Organization Identity"
	}
	if len(cfg.AllowedOrigins) == 0 {
		cfg.AllowedOrigins = []string{"https://identity.internal", "http://localhost:8080"}
	}
	return &Service{
		store:       store,
		clients:     clientSvc,
		sessions:    sessionSvc,
		tokens:      tokenSvc,
		tokenHasher: tokenHasher,
		chCache:     chCache,
		cfg:         cfg,
	}
}

func (s *Service) BeginRegistration(ctx context.Context, userID string) (RegistrationOptions, error) {
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil || user.Status != identity.UserStatusActive {
		return RegistrationOptions{}, identity.ErrInvalidCredentials
	}
	challenge, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return RegistrationOptions{}, err
	}
	now := time.Now().UTC()
	ttl := 5 * time.Minute
	ch := identity.AuthChallenge{
		ID:            uuid.NewString(),
		ChallengeType: identity.ChallengeWebAuthnReg,
		TokenHash:     s.tokenHasher.HashChallengeToken(challenge),
		UserID:        &user.ID,
		MaxAttempts:   1,
		ExpiresAt:     now.Add(ttl),
		CreatedAt:     now,
	}
	if err := s.saveChallenge(ctx, ch, ttl); err != nil {
		return RegistrationOptions{}, err
	}
	return RegistrationOptions{
		Challenge: challenge,
		RP:        RPInfo{ID: s.cfg.RPID, Name: s.cfg.RPName},
		User: RPUserInfo{
			ID:          base64.RawURLEncoding.EncodeToString([]byte(user.ID)),
			Name:        user.Email,
			DisplayName: user.DisplayName,
		},
		TimeoutMS: 300000,
		PubKeyAlgs: []PubKeyAlgParam{
			{Type: "public-key", Alg: AlgES256},
			{Type: "public-key", Alg: AlgEdDSA},
			{Type: "public-key", Alg: AlgRS256},
		},
	}, nil
}

func (s *Service) FinishRegistration(
	ctx context.Context,
	userID, challenge, clientDataJSONB64, attestationObjectB64, label string,
	transports []string,
) (identity.WebAuthnCredential, error) {
	if challenge == "" {
		return identity.WebAuthnCredential{}, identity.ErrChallengeInvalid
	}
	ch, err := s.consumeChallenge(ctx, identity.ChallengeWebAuthnReg, challenge)
	if err != nil || ch.UserID == nil || *ch.UserID != userID {
		return identity.WebAuthnCredential{}, identity.ErrChallengeInvalid
	}

	verified, err := VerifyRegistration(
		s.cfg.RPID,
		s.cfg.AllowedOrigins,
		challenge,
		s.cfg.RequireUserVerification,
		clientDataJSONB64,
		attestationObjectB64,
	)
	if err != nil {
		return identity.WebAuthnCredential{}, err
	}

	cred := identity.WebAuthnCredential{
		ID:             uuid.NewString(),
		UserID:         userID,
		CredentialID:   verified.CredentialID,
		PublicKeyJSON:  verified.PublicKeyJSON,
		Algorithm:      verified.Algorithm,
		SignCount:      verified.SignCount,
		AAGUID:         verified.AAGUID,
		Transports:     transports,
		BackupEligible: verified.BackupEligible,
		BackupState:    verified.BackupState,
		Label:          strings.TrimSpace(label),
	}
	return s.store.CreateWebAuthnCredential(ctx, cred)
}

func (s *Service) ListCredentials(ctx context.Context, userID string) ([]identity.WebAuthnCredential, error) {
	return s.store.ListWebAuthnCredentials(ctx, userID)
}

func (s *Service) DeleteCredential(ctx context.Context, userID, id string) error {
	return s.store.DeleteWebAuthnCredential(ctx, userID, id)
}

func (s *Service) BeginLogin(ctx context.Context, clientID, email string) (LoginOptions, error) {
	if _, err := s.clients.GetClient(ctx, clientID); err != nil {
		return LoginOptions{}, identity.ErrUnauthorizedClient
	}
	var allow []AllowCredentialItem
	var uidPtr *string
	if normEmail := identity.NormalizeEmail(email); normEmail != "" {
		if user, err := s.store.GetUserByEmail(ctx, normEmail); err == nil && user.Status == identity.UserStatusActive {
			uidPtr = &user.ID
			creds, _ := s.store.ListWebAuthnCredentials(ctx, user.ID)
			for _, c := range creds {
				allow = append(allow, AllowCredentialItem{
					Type:       "public-key",
					ID:         c.CredentialID,
					Transports: c.Transports,
				})
			}
		}
	}

	challenge, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		return LoginOptions{}, err
	}
	now := time.Now().UTC()
	ttl := 5 * time.Minute
	ch := identity.AuthChallenge{
		ID:            uuid.NewString(),
		ChallengeType: identity.ChallengeWebAuthnAuth,
		TokenHash:     s.tokenHasher.HashChallengeToken(challenge),
		UserID:        uidPtr,
		MaxAttempts:   1,
		ExpiresAt:     now.Add(ttl),
		CreatedAt:     now,
	}
	if err := s.saveChallenge(ctx, ch, ttl); err != nil {
		return LoginOptions{}, err
	}

	uv := "preferred"
	if s.cfg.RequireUserVerification {
		uv = "required"
	}
	return LoginOptions{
		Challenge:        challenge,
		RPID:             s.cfg.RPID,
		TimeoutMS:        300000,
		AllowCredentials: allow,
		UserVerification: uv,
	}, nil
}

func (s *Service) FinishLogin(
	ctx context.Context,
	client identity.OAuthClient,
	requestedScopes []string,
	challenge string,
	credentialID string,
	clientDataJSONB64 string,
	authDataB64 string,
	signatureB64 string,
	dpopJKT string,
	ipAddress, userAgent, deviceLabel string,
) (tokens.TokenPair, identity.User, error) {
	scopes, err := clients.ValidateGrantAndScopes(client, "password", requestedScopes)
	if err != nil {
		if _, err2 := clients.ValidateGrantAndScopes(client, "authorization_code", requestedScopes); err2 != nil {
			return tokens.TokenPair{}, identity.User{}, err
		}
		scopes, _ = clients.ValidateGrantAndScopes(client, "authorization_code", requestedScopes)
	}
	if client.RequireDPoP && dpopJKT == "" {
		return tokens.TokenPair{}, identity.User{}, identity.ErrDPoPRequired
	}
	ch, err := s.consumeChallenge(ctx, identity.ChallengeWebAuthnAuth, challenge)
	if err != nil {
		return tokens.TokenPair{}, identity.User{}, identity.ErrChallengeInvalid
	}

	cred, err := s.store.GetWebAuthnCredentialByCredID(ctx, credentialID)
	if err != nil {
		return tokens.TokenPair{}, identity.User{}, identity.ErrInvalidCredentials
	}
	if ch.UserID != nil && *ch.UserID != cred.UserID {
		return tokens.TokenPair{}, identity.User{}, identity.ErrInvalidCredentials
	}

	user, err := s.store.GetUserByID(ctx, cred.UserID)
	if err != nil || user.Status != identity.UserStatusActive {
		return tokens.TokenPair{}, identity.User{}, identity.ErrInvalidCredentials
	}
	if client.RequireVerifiedEmail && !user.EmailVerified {
		return tokens.TokenPair{}, identity.User{}, identity.ErrEmailNotVerified
	}

	verified, err := VerifyAssertion(
		s.cfg.RPID,
		s.cfg.AllowedOrigins,
		challenge,
		s.cfg.RequireUserVerification,
		cred,
		clientDataJSONB64,
		authDataB64,
		signatureB64,
	)
	if err != nil {
		if errors.Is(err, ErrClonedAuthenticator) {
			return tokens.TokenPair{}, identity.User{}, identity.ErrInvalidCredentials
		}
		return tokens.TokenPair{}, identity.User{}, err
	}
	if err := s.store.UpdateWebAuthnSignCount(ctx, cred.CredentialID, verified.NewSignCount); err != nil {
		return tokens.TokenPair{}, identity.User{}, err
	}

	sess, err := s.sessions.CreateWithAMR(ctx, user.ID, client.ID, client.ClientID, []string{"webauthn", "mfa"}, ipAddress, userAgent, deviceLabel)
	if err != nil {
		return tokens.TokenPair{}, identity.User{}, err
	}
	pair, err := s.tokens.IssueSessionTokensWithOptions(ctx, user, client, sess, scopes, "", dpopJKT)
	if err != nil {
		return tokens.TokenPair{}, identity.User{}, err
	}
	user.PasswordHash = ""
	return pair, user, nil
}

func (s *Service) saveChallenge(ctx context.Context, ch identity.AuthChallenge, ttl time.Duration) error {
	if s.chCache != nil {
		if err := s.chCache.PutChallenge(ctx, ch, ttl); err == nil {
			return nil
		}
	}
	_, err := s.store.CreateChallengeWithOutbox(ctx, ch, false, nil)
	return err
}

func (s *Service) consumeChallenge(ctx context.Context, chType identity.ChallengeType, raw string) (identity.AuthChallenge, error) {
	hash := s.tokenHasher.HashChallengeToken(raw)
	if s.chCache != nil {
		if ch, ok, err := s.chCache.ConsumeChallenge(ctx, chType, hash); err == nil && ok {
			if !ch.ExpiresAt.After(time.Now().UTC()) {
				return identity.AuthChallenge{}, identity.ErrChallengeInvalid
			}
			return ch, nil
		}
	}
	ch, err := s.store.GetChallengeByHash(ctx, chType, hash)
	if err != nil || ch.ConsumedAt != nil || !ch.ExpiresAt.After(time.Now().UTC()) {
		return identity.AuthChallenge{}, identity.ErrChallengeInvalid
	}
	if err := s.store.ConsumeChallenge(ctx, ch.ID); err != nil {
		return identity.AuthChallenge{}, identity.ErrChallengeInvalid
	}
	return ch, nil
}
