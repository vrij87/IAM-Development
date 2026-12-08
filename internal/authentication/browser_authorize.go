package authentication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/cryptography"
)

type BrowserAuthorizeTx struct {
	ClientID          string   `json:"cid"`
	ClientUUID        string   `json:"cuuid"`
	ClientName        string   `json:"cname"`
	RedirectURI       string   `json:"ruri"`
	Scopes            []string `json:"scp"`
	CodeChallenge     string   `json:"cc"`
	Nonce             string   `json:"nonce,omitempty"`
	State             string   `json:"state,omitempty"`
	MFAChallengeToken string   `json:"mfa_tok,omitempty"`
	ExpiresAt         int64    `json:"exp"`
}

type BrowserAuthorizeValidation struct {
	Client          identity.OAuthClient
	RedirectURI     string
	Scopes          []string
	CodeChallenge   string
	Nonce           string
	State           string
	RedirectError   string
	ErrorDesc       string
}

type BrowserAuthorizeOutcome struct {
	Code              string
	RedirectURI       string
	State             string
	MFARequired       bool
	SealedTx          string
	MFAChallengeToken string
}

// ValidateBrowserAuthorize validates OAuth 2.1 / OIDC GET /authorize parameters.
// An error is ONLY returned when client_id or redirect_uri is invalid (never redirect to untrusted URIs);
// parameter errors after redirect_uri validation populate RedirectError for a safe 302 error redirect.
func (s *Service) ValidateBrowserAuthorize(
	ctx context.Context,
	clientID string,
	redirectURI string,
	responseType string,
	requestedScopes []string,
	codeChallenge string,
	codeChallengeMethod string,
	nonce string,
	state string,
) (BrowserAuthorizeValidation, error) {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(redirectURI) == "" {
		return BrowserAuthorizeValidation{}, identity.ErrInvalidRedirectURI
	}
	client, err := s.clients.GetClient(ctx, strings.TrimSpace(clientID))
	if err != nil {
		return BrowserAuthorizeValidation{}, identity.ErrUnauthorizedClient
	}
	if client.Status != "active" {
		return BrowserAuthorizeValidation{}, identity.ErrClientDisabled
	}

	redirectOK := false
	for _, u := range client.RedirectURIs {
		if u == redirectURI {
			redirectOK = true
			break
		}
	}
	if !redirectOK {
		return BrowserAuthorizeValidation{}, identity.ErrInvalidRedirectURI
	}

	res := BrowserAuthorizeValidation{
		Client:      client,
		RedirectURI: redirectURI,
		State:       state,
	}

	if strings.TrimSpace(responseType) != "code" {
		res.RedirectError = "unsupported_response_type"
		res.ErrorDesc = "response_type must be code"
		return res, nil
	}
	if strings.ToUpper(strings.TrimSpace(codeChallengeMethod)) != "S256" || len(strings.TrimSpace(codeChallenge)) < 43 {
		res.RedirectError = "invalid_request"
		res.ErrorDesc = "code_challenge_method=S256 and valid code_challenge are required"
		return res, nil
	}
	cleanNonce := strings.TrimSpace(nonce)
	if len(cleanNonce) > 256 {
		res.RedirectError = "invalid_request"
		res.ErrorDesc = "nonce exceeds maximum length"
		return res, nil
	}

	scopes, err := clients.ValidateGrantAndScopes(client, "authorization_code", requestedScopes)
	if err != nil {
		if errors.Is(err, identity.ErrGrantNotAllowed) {
			res.RedirectError = "unauthorized_client"
			res.ErrorDesc = err.Error()
			return res, nil
		}
		res.RedirectError = "invalid_scope"
		res.ErrorDesc = err.Error()
		return res, nil
	}

	res.Scopes = scopes
	res.CodeChallenge = strings.TrimSpace(codeChallenge)
	res.Nonce = cleanNonce
	return res, nil
}

func (s *Service) SealBrowserAuthorizeTx(tx BrowserAuthorizeTx, csrfToken string) (string, error) {
	if s.envelopeCipher == nil || strings.TrimSpace(csrfToken) == "" {
		return "", errors.New("browser authorize cipher or csrf token missing")
	}
	raw, err := json.Marshal(tx)
	if err != nil {
		return "", err
	}
	aad := "authorize-tx:" + s.tokenHasher.HashChallengeToken(csrfToken)
	return s.envelopeCipher.Encrypt(aad, string(raw))
}

func (s *Service) UnsealBrowserAuthorizeTx(sealed string, csrfToken string) (BrowserAuthorizeTx, error) {
	if s.envelopeCipher == nil || strings.TrimSpace(sealed) == "" || strings.TrimSpace(csrfToken) == "" {
		return BrowserAuthorizeTx{}, identity.ErrChallengeInvalid
	}
	aad := "authorize-tx:" + s.tokenHasher.HashChallengeToken(csrfToken)
	plain, err := s.envelopeCipher.Decrypt(aad, sealed)
	if err != nil {
		return BrowserAuthorizeTx{}, identity.ErrChallengeInvalid
	}
	var tx BrowserAuthorizeTx
	if err := json.Unmarshal([]byte(plain), &tx); err != nil {
		return BrowserAuthorizeTx{}, identity.ErrChallengeInvalid
	}
	if tx.ExpiresAt <= time.Now().UTC().Unix() || tx.ClientID == "" || tx.RedirectURI == "" {
		return BrowserAuthorizeTx{}, identity.ErrChallengeInvalid
	}
	return tx, nil
}

// SubmitBrowserAuthorizePassword verifies interactive user credentials bound to an encrypted OAuth 2.1 tx.
func (s *Service) SubmitBrowserAuthorizePassword(
	ctx context.Context,
	tx BrowserAuthorizeTx,
	csrfToken string,
	email string,
	password string,
	ipAddress, userAgent string,
) (BrowserAuthorizeOutcome, error) {
	client, err := s.clients.GetClient(ctx, tx.ClientID)
	if err != nil || client.Status != "active" {
		return BrowserAuthorizeOutcome{}, identity.ErrClientDisabled
	}

	normEmail := identity.NormalizeEmail(email)
	user, err := s.verifyPasswordCredentials(ctx, client.ClientID, normEmail, password, ipAddress, userAgent)
	if err != nil {
		return BrowserAuthorizeOutcome{}, err
	}
	if client.RequireVerifiedEmail && !user.EmailVerified {
		s.metrics.RecordAuthLogin("email_not_verified")
		return BrowserAuthorizeOutcome{}, identity.ErrEmailNotVerified
	}

	mfaEnabled := false
	if s.mfaSvc != nil {
		mfaEnabled, err = s.mfaSvc.IsEnabled(ctx, user.ID)
		if err != nil {
			return BrowserAuthorizeOutcome{}, err
		}
	}
	if client.RequireMFA && !mfaEnabled {
		return BrowserAuthorizeOutcome{}, identity.ErrMFAEnrollmentRequired
	}

	if mfaEnabled {
		rawChallenge, err := cryptography.GenerateOpaqueToken(32)
		if err != nil {
			return BrowserAuthorizeOutcome{}, err
		}
		now := time.Now().UTC()
		ch := identity.AuthChallenge{
			ID:            uuid.NewString(),
			ChallengeType: identity.ChallengeMFA,
			TokenHash:     s.tokenHasher.HashChallengeToken(rawChallenge),
			UserID:        &user.ID,
			ClientUUID:    &client.ID,
			Provider:      "pwd",
			RedirectURI:   tx.RedirectURI,
			Scopes:        tx.Scopes,
			IPAddress:     ipAddress,
			UserAgent:     userAgent,
			MaxAttempts:   s.p2Policy.MFAChallengeMaxAttempts,
			ExpiresAt:     now.Add(s.p2Policy.MFAChallengeTTL),
			CreatedAt:     now,
		}
		if err := s.saveEphemeralChallenge(ctx, ch, s.p2Policy.MFAChallengeTTL); err != nil {
			return BrowserAuthorizeOutcome{}, err
		}
		nextTx := tx
		nextTx.MFAChallengeToken = rawChallenge
		nextTx.ExpiresAt = now.Add(s.p2Policy.MFAChallengeTTL).Unix()
		sealed, err := s.SealBrowserAuthorizeTx(nextTx, csrfToken)
		if err != nil {
			return BrowserAuthorizeOutcome{}, err
		}
		s.metrics.RecordAuthLogin("mfa_required")
		return BrowserAuthorizeOutcome{
			MFARequired:       true,
			SealedTx:          sealed,
			MFAChallengeToken: rawChallenge,
			RedirectURI:       tx.RedirectURI,
			State:             tx.State,
		}, nil
	}

	code, err := s.issueAuthCodeChallenge(ctx, user.ID, client.ID, tx.RedirectURI, tx.Scopes, []string{"pwd"}, tx.CodeChallenge, tx.Nonce, ipAddress, userAgent)
	if err != nil {
		return BrowserAuthorizeOutcome{}, err
	}
	s.recordAttempt(ctx, user.ID, user.Normalized, client.ClientID, ipAddress, userAgent, true, "")
	return BrowserAuthorizeOutcome{
		Code:        code,
		RedirectURI: tx.RedirectURI,
		State:       tx.State,
	}, nil
}

// SubmitBrowserAuthorizeMFA completes MFA verification for a pending browser OAuth 2.1 authorize tx.
func (s *Service) SubmitBrowserAuthorizeMFA(
	ctx context.Context,
	tx BrowserAuthorizeTx,
	mfaCode string,
	ipAddress, userAgent string,
) (BrowserAuthorizeOutcome, error) {
	if s.rateLimiter != nil && ipAddress != "" {
		if ok, _, err := s.rateLimiter.Allow(ctx, "mfa:ip:"+ipAddress, 15, 15*time.Minute); err == nil && !ok {
			return BrowserAuthorizeOutcome{}, identity.ErrRateLimited
		}
	}
	if tx.MFAChallengeToken == "" || s.mfaSvc == nil {
		return BrowserAuthorizeOutcome{}, identity.ErrChallengeInvalid
	}

	hash := s.tokenHasher.HashChallengeToken(tx.MFAChallengeToken)
	ch, fromCache, err := s.loadEphemeralChallenge(ctx, identity.ChallengeMFA, hash)
	if err != nil || ch.ConsumedAt != nil || !ch.ExpiresAt.After(time.Now().UTC()) || ch.UserID == nil || ch.ClientUUID == nil {
		return BrowserAuthorizeOutcome{}, identity.ErrChallengeInvalid
	}
	if *ch.ClientUUID != tx.ClientUUID || ch.Attempts >= ch.MaxAttempts {
		return BrowserAuthorizeOutcome{}, identity.ErrChallengeInvalid
	}

	if err := s.mfaSvc.VerifyCode(ctx, *ch.UserID, mfaCode); err != nil {
		if fromCache && s.challengeCache != nil {
			_, _, _ = s.challengeCache.IncrementChallengeAttempts(ctx, identity.ChallengeMFA, hash, ch.MaxAttempts, time.Until(ch.ExpiresAt))
		} else {
			attempts, _ := s.store.IncrementChallengeAttempts(ctx, ch.ID)
			if attempts >= ch.MaxAttempts {
				_ = s.store.ConsumeChallenge(ctx, ch.ID)
			}
		}
		s.recordAttempt(ctx, *ch.UserID, "", tx.ClientID, ipAddress, userAgent, false, "mfa_failed")
		return BrowserAuthorizeOutcome{}, identity.ErrInvalidMFACode
	}

	if fromCache && s.challengeCache != nil {
		if _, ok, err := s.challengeCache.ConsumeChallenge(ctx, identity.ChallengeMFA, hash); err != nil || !ok {
			return BrowserAuthorizeOutcome{}, identity.ErrChallengeInvalid
		}
	} else if err := s.store.ConsumeChallenge(ctx, ch.ID); err != nil {
		return BrowserAuthorizeOutcome{}, identity.ErrChallengeInvalid
	}

	user, err := s.store.GetUserByID(ctx, *ch.UserID)
	if err != nil || user.Status != identity.UserStatusActive {
		return BrowserAuthorizeOutcome{}, identity.ErrInvalidCredentials
	}
	client, err := s.clients.GetClient(ctx, tx.ClientID)
	if err != nil || client.Status != "active" {
		return BrowserAuthorizeOutcome{}, identity.ErrClientDisabled
	}

	code, err := s.issueAuthCodeChallenge(ctx, user.ID, client.ID, tx.RedirectURI, tx.Scopes, []string{"pwd", "mfa"}, tx.CodeChallenge, tx.Nonce, ipAddress, userAgent)
	if err != nil {
		return BrowserAuthorizeOutcome{}, err
	}
	s.recordAttempt(ctx, user.ID, user.Normalized, client.ClientID, ipAddress, userAgent, true, "")
	return BrowserAuthorizeOutcome{
		Code:        code,
		RedirectURI: tx.RedirectURI,
		State:       tx.State,
	}, nil
}

var _ = fmt.Sprintf
