package httpapi_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/org/identity-service/internal/authentication"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/httpapi"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/mfa"
	"github.com/org/identity-service/internal/outbox"
	"github.com/org/identity-service/internal/recovery"
	"github.com/org/identity-service/internal/sessions"
	"github.com/org/identity-service/internal/social"
	"github.com/org/identity-service/internal/store/memory"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/internal/users"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/middleware"
	"github.com/org/identity-service/pkg/observability"
	"github.com/pquerna/otp/totp"
)

type recordingEmailSender struct {
	resetEmails  []string
	verifyEmails []string
	inviteEmails []string
}

func (r *recordingEmailSender) SendPasswordReset(_ context.Context, toEmail, _ string, _ time.Time) error {
	r.resetEmails = append(r.resetEmails, toEmail)
	return nil
}

func (r *recordingEmailSender) SendEmailVerification(_ context.Context, toEmail, _ string, _ time.Time) error {
	r.verifyEmails = append(r.verifyEmails, toEmail)
	return nil
}

func (r *recordingEmailSender) SendInvite(_ context.Context, toEmail, _ string, _ time.Time) error {
	r.inviteEmails = append(r.inviteEmails, toEmail)
	return nil
}

type phase2TestEnv struct {
	*testHarness
	store       *memory.Store
	recoverySvc *recovery.Service
	socialReg   *social.Registry
	tokenSvc    *tokens.Service
	jwtSvc      *jwt.TokenService
	emailRec    *recordingEmailSender
}

type mockSocialProvider struct {
	userByCode      map[string]*social.ExternalUser
	lastChallenge   string
	lastNonce       string
	verifiedPKCE    bool
}

func (m *mockSocialProvider) GetAuthorizationURL(state, nonce string) string {
	return m.GetAuthorizationURLWithPKCE(state, nonce, "")
}

func (m *mockSocialProvider) GetAuthorizationURLWithPKCE(state, nonce, codeChallenge string) string {
	m.lastChallenge = codeChallenge
	m.lastNonce = nonce
	return "https://accounts.example.com/auth?state=" + url.QueryEscape(state) +
		"&nonce=" + url.QueryEscape(nonce) +
		"&code_challenge=" + url.QueryEscape(codeChallenge) +
		"&code_challenge_method=S256"
}

func (m *mockSocialProvider) ExchangeCode(_ context.Context, code string) (*social.TokenSet, error) {
	return &social.TokenSet{AccessToken: "ext-tok-" + code}, nil
}

func (m *mockSocialProvider) ExchangeCodeWithVerifier(_ context.Context, code, codeVerifier string) (*social.TokenSet, error) {
	if m.lastChallenge == "" || codeVerifier == "" {
		return nil, errors.New("missing PKCE challenge or verifier")
	}
	if social.ComputePKCEChallengeS256(codeVerifier) != m.lastChallenge {
		return nil, errors.New("PKCE code_verifier mismatch")
	}
	m.verifiedPKCE = true
	return &social.TokenSet{AccessToken: "ext-tok-" + code}, nil
}

func (m *mockSocialProvider) GetUserInfo(_ context.Context, ts *social.TokenSet) (*social.ExternalUser, error) {
	code := strings.TrimPrefix(ts.AccessToken, "ext-tok-")
	u, ok := m.userByCode[code]
	if !ok {
		return nil, identity.ErrInvalidCredentials
	}
	return u, nil
}

type capturingPublisher struct {
	events []identity.OutboxEvent
}

func (c *capturingPublisher) Publish(_ context.Context, ev identity.OutboxEvent) error {
	c.events = append(c.events, ev)
	return nil
}

func (c *capturingPublisher) Close() error { return nil }

func newPhase2Env(t *testing.T) *phase2TestEnv {
	t.Helper()
	store := memory.NewStore()
	memCache := cache.NewMemoryCache()

	km, err := jwt.NewKeyManager(t.TempDir(), "RS256", time.Hour, testKEKHex)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	th, err := cryptography.NewTokenHasher("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("NewTokenHasher: %v", err)
	}
	envCipher, err := cryptography.NewVersionedEnvelopeCipher(1, testMFAKEKHex, nil)
	if err != nil {
		t.Fatalf("NewVersionedEnvelopeCipher: %v", err)
	}
	ph := cryptography.NewPasswordHasher(cryptography.Argon2Params{
		MemoryKiB:      16 * 1024,
		Iterations:     1,
		Parallelism:    1,
		SaltLength:     16,
		KeyLength:      32,
		MaxConcurrency: 8,
	})
	proxyResolver, _ := middleware.NewTrustedProxyResolver(nil)

	jwtSvc := jwt.NewTokenService("https://identity.internal", km)
	clientSvc := clients.NewService(store, memCache, memCache, th)
	clientSvc.SetRevocationCache(memCache)
	userSvc := users.NewService(store, ph, th, memCache, 10*time.Minute)
	sessionSvc := sessions.NewService(store, memCache, 24*time.Hour, 10*time.Minute)
	tokenSvc := tokens.NewService(store, memCache, jwtSvc, th, 10*time.Minute, 24*time.Hour)
	mfaSvc := mfa.NewService(store, memCache, envCipher, th, "Org IAM", 8, 24*time.Hour, 10*time.Minute, 30*time.Second, 5*time.Minute)
	recoverySvc := recovery.NewService(store, ph, th, memCache, memCache, 15*time.Minute, 24*time.Hour, 24*time.Hour, 10*time.Minute)
	emailRec := &recordingEmailSender{}
	userSvc.SetEmailSender(emailRec)
	recoverySvc.SetEmailSender(emailRec)
	socialReg := social.NewRegistry(nil)

	authSvc, err := authentication.NewService(
		store, clientSvc, sessionSvc, tokenSvc, mfaSvc, socialReg, ph, th, envCipher, memCache, memCache, memCache,
		authentication.RateLimitPolicy{PairMaxAttempts: 5, AccountMaxAttempts: 8, IPMaxAttempts: 20, Window: 15 * time.Minute, LockoutDuration: 5 * time.Minute},
		authentication.Phase2Policy{MFAChallengeTTL: 5 * time.Minute, MFAChallengeMaxAttempts: 5, SocialStateTTL: 10 * time.Minute},
	)
	if err != nil {
		t.Fatalf("authentication.NewService: %v", err)
	}

	srv := httpapi.NewServer(
		observability.NewLogger(),
		store, memCache, authSvc, userSvc, clientSvc, sessionSvc, tokenSvc, mfaSvc, recoverySvc, km, proxyResolver,
		httpapi.ServerOptions{
			RegistrationMode: config.RegistrationAdminOnly,
			AdminMaxAttempts: 100,
			AdminWindow:      time.Minute,
			AdminSecret:      testAdminSecret,
		},
	)
	return &phase2TestEnv{
		testHarness: &testHarness{publicHandler: srv.Handler(), adminHandler: srv.AdminHandler()},
		store:       store,
		recoverySvc: recoverySvc,
		socialReg:   socialReg,
		tokenSvc:    tokenSvc,
		jwtSvc:      jwtSvc,
		emailRec:    emailRec,
	}
}

func TestPhase2_MFA_Recovery_Social_And_Outbox(t *testing.T) {
	env := newPhase2Env(t)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Setup confidential client (crm-web) and MFA-enforced client (vault-web)
	crmRes := env.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":     "crm-web",
		"name":          "CRM Web",
		"client_type":   "confidential",
		"auth_method":   "client_secret_basic",
		"redirect_uris": []string{"https://crm.org.internal/callback"},
	}, adminHeaders)
	crmSecret := decodeMap(t, crmRes)["client_secret"].(string)

	vaultRes := env.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":   "vault-web",
		"name":        "Vault Web",
		"client_type": "confidential",
		"auth_method": "client_secret_basic",
		"require_mfa": true,
	}, adminHeaders)
	vaultSecret := decodeMap(t, vaultRes)["client_secret"].(string)

	// Provision user Alice
	uRes := env.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "alice@org.internal",
		"password":     "StrongPassphrase!2026",
		"display_name": "Alice",
	}, adminHeaders)
	userID := decodeMap(t, uRes)["id"].(string)

	// 1. Client policy require_mfa=true blocks user before MFA enrollment (403)
	noMFALogin := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "alice@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("vault-web", vaultSecret)})
	if noMFALogin.Code != http.StatusForbidden {
		t.Fatalf("vault-web login without MFA enrollment expected 403, got %d", noMFALogin.Code)
	}

	// 2. Login to crm-web twice; confirm TOTP on session 1 revokes pre-MFA session 0 but keeps session 1 active
	login0 := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "alice@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)})
	preMFAAccess := decodeMap(t, login0)["tokens"].(map[string]any)["access_token"].(string)

	login1 := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "alice@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)})
	access1 := decodeMap(t, login1)["tokens"].(map[string]any)["access_token"].(string)

	enrollRes := env.doPublic(t, "POST", "/v1/auth/mfa/enroll", nil, map[string]string{"Authorization": "Bearer " + access1})
	if enrollRes.Code != http.StatusOK {
		t.Fatalf("mfa enroll expected 200, got %d: %s", enrollRes.Code, enrollRes.Body.String())
	}
	totpSecret := decodeMap(t, enrollRes)["secret"].(string)

	// Verify encrypted secret at rest in store != plaintext secret and key_version = 1
	storedMFA, err := env.store.GetMFAMethod(context.Background(), userID, "totp")
	if err != nil || storedMFA.EncryptedSecret == totpSecret || strings.Contains(storedMFA.EncryptedSecret, totpSecret) || storedMFA.KeyVersion != 1 {
		t.Fatal("TOTP secret must be encrypted at rest with key_version=1")
	}

	code1, err := totp.GenerateCode(totpSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	confirmRes := env.doPublic(t, "POST", "/v1/auth/mfa/confirm", map[string]any{
		"code": code1,
	}, map[string]string{"Authorization": "Bearer " + access1})
	if confirmRes.Code != http.StatusOK {
		t.Fatalf("mfa confirm expected 200, got %d: %s", confirmRes.Code, confirmRes.Body.String())
	}
	// Pre-MFA session 0 must be revoked; confirming session 1 remains active
	if mePre := env.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + preMFAAccess}); mePre.Code != http.StatusUnauthorized {
		t.Fatalf("expected other pre-MFA session to be revoked on MFA confirm, got %d", mePre.Code)
	}
	if meCur := env.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + access1}); meCur.Code != http.StatusOK {
		t.Fatalf("expected confirming session to remain valid, got %d", meCur.Code)
	}
	recCodesAny := decodeMap(t, confirmRes)["recovery_codes"].([]any)
	if len(recCodesAny) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(recCodesAny))
	}
	recovery0 := recCodesAny[0].(string)

	// 3. Subsequent login requires MFA challenge (no tokens yet)
	chalLogin := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "alice@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("vault-web", vaultSecret)})
	if chalLogin.Code != http.StatusOK {
		t.Fatalf("login expecting MFA challenge got %d", chalLogin.Code)
	}
	chalBody := decodeMap(t, chalLogin)
	if mfaReq, _ := chalBody["mfa_required"].(bool); !mfaReq {
		t.Fatal("expected mfa_required=true")
	}
	if _, hasTokens := chalBody["tokens"]; hasTokens {
		t.Fatal("tokens must not be issued before MFA verification")
	}
	chalToken := chalBody["mfa_challenge_token"].(string)

	// Cross-client MFA verify must be rejected
	crossVerify := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
		"mfa_challenge_token": chalToken,
		"code":                recovery0,
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)})
	if crossVerify.Code != http.StatusUnauthorized {
		t.Fatalf("cross-client MFA verify expected 401, got %d", crossVerify.Code)
	}

	// Replaying the same TOTP code1 used during confirm within the same 30s window must fail!
	replayTOTP := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
		"mfa_challenge_token": chalToken,
		"code":                code1,
	}, map[string]string{"Authorization": basicAuthHeader("vault-web", vaultSecret)})
	if replayTOTP.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP replay within same window expected 401, got %d", replayTOTP.Code)
	}

	// Verify with one-time recovery code succeeds
	verifyOK := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
		"mfa_challenge_token": chalToken,
		"code":                recovery0,
	}, map[string]string{"Authorization": basicAuthHeader("vault-web", vaultSecret)})
	if verifyOK.Code != http.StatusOK {
		t.Fatalf("MFA verify with recovery code expected 200, got %d: %s", verifyOK.Code, verifyOK.Body.String())
	}
	mfaAccess := decodeMap(t, verifyOK)["tokens"].(map[string]any)["access_token"].(string)

	// Reusing recovery0 on a new challenge must fail, AND 5 bad attempts exhausts the challenge!
	chalLogin2 := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "alice@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("vault-web", vaultSecret)})
	chalToken2 := decodeMap(t, chalLogin2)["mfa_challenge_token"].(string)

	for i := 0; i < 5; i++ {
		badMFA := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
			"mfa_challenge_token": chalToken2,
			"code":                "000000",
		}, map[string]string{"Authorization": basicAuthHeader("vault-web", vaultSecret)})
		if badMFA.Code != http.StatusUnauthorized {
			t.Fatalf("bad MFA attempt %d expected 401, got %d", i+1, badMFA.Code)
		}
	}
	// Challenge2 is now exhausted even with a valid unused recovery code!
	exhausted := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
		"mfa_challenge_token": chalToken2,
		"code":                recCodesAny[1].(string),
	}, map[string]string{"Authorization": basicAuthHeader("vault-web", vaultSecret)})
	if exhausted.Code != http.StatusUnauthorized {
		t.Fatalf("exhausted MFA challenge expected 401, got %d", exhausted.Code)
	}

	// 4. Email verification & Password recovery
	verifyReqTok, err := env.recoverySvc.RequestEmailVerification(context.Background(), userID, "192.0.2.10", "test")
	if err != nil {
		t.Fatalf("RequestEmailVerification: %v", err)
	}
	confirmEmailRes := env.doPublic(t, "POST", "/v1/auth/email/verify/confirm", map[string]any{
		"verify_token": verifyReqTok,
	}, nil)
	if confirmEmailRes.Code != http.StatusOK {
		t.Fatalf("confirm email expected 200, got %d", confirmEmailRes.Code)
	}
	uAfterVerify, _ := env.store.GetUserByID(context.Background(), userID)
	if !uAfterVerify.EmailVerified {
		t.Fatal("expected user email_verified=true")
	}

	// Forgot password returns 202 uniformly for unknown & known emails
	forgotUnknown := env.doPublic(t, "POST", "/v1/auth/password/forgot", map[string]any{
		"email": "nobody@org.internal",
	}, nil)
	if forgotUnknown.Code != http.StatusAccepted {
		t.Fatalf("forgot password unknown expected 202, got %d", forgotUnknown.Code)
	}
	staleResetTok, err := env.recoverySvc.RequestPasswordReset(context.Background(), "alice@org.internal", "192.0.2.10", "test")
	if err != nil || staleResetTok == "" {
		t.Fatalf("RequestPasswordReset 1: %v", err)
	}
	// Requesting a new reset token invalidates staleResetTok
	resetTok, err := env.recoverySvc.RequestPasswordReset(context.Background(), "alice@org.internal", "192.0.2.10", "test")
	if err != nil || resetTok == "" {
		t.Fatalf("RequestPasswordReset 2: %v", err)
	}
	if staleRes := env.doPublic(t, "POST", "/v1/auth/password/reset", map[string]any{
		"reset_token":  staleResetTok,
		"new_password": "BrandNewPassword!2027",
	}, nil); staleRes.Code != http.StatusUnauthorized {
		t.Fatalf("invalidated prior reset token expected 401, got %d", staleRes.Code)
	}
	// Reusing the current password must fail (400) while leaving resetTok usable
	if sameRes := env.doPublic(t, "POST", "/v1/auth/password/reset", map[string]any{
		"reset_token":  resetTok,
		"new_password": "StrongPassphrase!2026",
	}, nil); sameRes.Code != http.StatusBadRequest {
		t.Fatalf("reusing current password expected 400, got %d", sameRes.Code)
	}

	resetRes := env.doPublic(t, "POST", "/v1/auth/password/reset", map[string]any{
		"reset_token":  resetTok,
		"new_password": "BrandNewPassword!2027",
	}, nil)
	if resetRes.Code != http.StatusOK {
		t.Fatalf("reset password expected 200, got %d: %s", resetRes.Code, resetRes.Body.String())
	}
	// Existing JWT mfaAccess must be immediately invalidated by password reset
	meAfterReset := env.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + mfaAccess})
	if meAfterReset.Code != http.StatusUnauthorized {
		t.Fatalf("existing JWT after password reset expected 401, got %d", meAfterReset.Code)
	}
	// Reusing resetTok must fail
	reuseReset := env.doPublic(t, "POST", "/v1/auth/password/reset", map[string]any{
		"reset_token":  resetTok,
		"new_password": "AnotherPassword!2027",
	}, nil)
	if reuseReset.Code != http.StatusUnauthorized {
		t.Fatalf("reused reset token expected 401, got %d", reuseReset.Code)
	}

	// 5. Social OIDC Login, CSRF state protection & explicit account linking
	env.socialReg.Register("google", &mockSocialProvider{
		userByCode: map[string]*social.ExternalUser{
			"code-new": {
				Subject:       "google-sub-999",
				Email:         "carol.social@org.internal",
				EmailVerified: true,
				DisplayName:   "Carol Social",
			},
			"code-collision": {
				Subject:       "google-sub-alice",
				Email:         "alice@org.internal",
				EmailVerified: true,
				DisplayName:   "Alice Google",
			},
			"code-unverified": {
				Subject:       "google-sub-unverified",
				Email:         "unverified@org.internal",
				EmailVerified: false,
				DisplayName:   "Unverified User",
			},
		},
	})

	// Non-allowlisted redirect_uri rejected
	badRedirect := env.doPublic(t, "GET", "/v1/auth/social/google?client_id=crm-web&redirect_uri=https://evil.com/cb", nil, nil)
	if badRedirect.Code != http.StatusBadRequest {
		t.Fatalf("non-allowlisted redirect_uri expected 400, got %d", badRedirect.Code)
	}

	startRes := env.doPublic(t, "GET", "/v1/auth/social/google?client_id=crm-web&redirect_uri=https://crm.org.internal/callback", nil, nil)
	if startRes.Code != http.StatusOK {
		t.Fatalf("social start expected 200, got %d: %s", startRes.Code, startRes.Body.String())
	}
	state := decodeMap(t, startRes)["state"].(string)

	// Invalid CSRF state rejected
	badStateCB := env.doPublic(t, "GET", "/v1/auth/social/google/callback?state=forged-state&code=code-new", nil, nil)
	if badStateCB.Code != http.StatusUnauthorized {
		t.Fatalf("forged state expected 401, got %d", badStateCB.Code)
	}

	// Valid social login provisions social user & issues tokens
	goodCB := env.doPublic(t, "GET", "/v1/auth/social/google/callback?state="+url.QueryEscape(state)+"&code=code-new", nil, nil)
	if goodCB.Code != http.StatusOK {
		t.Fatalf("social callback expected 200, got %d: %s", goodCB.Code, goodCB.Body.String())
	}
	if decodeMap(t, goodCB)["tokens"] == nil {
		t.Fatal("expected tokens from social login")
	}

	// Replaying state must fail (single-use CSRF state)
	replayCB := env.doPublic(t, "GET", "/v1/auth/social/google/callback?state="+url.QueryEscape(state)+"&code=code-new", nil, nil)
	if replayCB.Code != http.StatusUnauthorized {
		t.Fatalf("replayed social state expected 401, got %d", replayCB.Code)
	}

	// Collision with existing internal user (alice@org.internal) must NOT auto-link by email (returns 409)
	start2 := env.doPublic(t, "GET", "/v1/auth/social/google?client_id=crm-web", nil, nil)
	state2 := decodeMap(t, start2)["state"].(string)
	collisionCB := env.doPublic(t, "GET", "/v1/auth/social/google/callback?state="+url.QueryEscape(state2)+"&code=code-collision", nil, nil)
	if collisionCB.Code != http.StatusConflict {
		t.Fatalf("unlinked email collision expected 409, got %d: %s", collisionCB.Code, collisionCB.Body.String())
	}

	// Explicit authenticated account linking requires CSRF state + nonce + PKCE
	aliceLogin := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "alice@org.internal",
		"password": "BrandNewPassword!2027",
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)})
	aliceChal := decodeMap(t, aliceLogin)["mfa_challenge_token"].(string)
	aliceMFA := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
		"mfa_challenge_token": aliceChal,
		"code":                recCodesAny[2].(string),
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)})
	aliceTok := decodeMap(t, aliceMFA)["tokens"].(map[string]any)["access_token"].(string)

	// Linking without CSRF state must fail
	noStateLink := env.doPublic(t, "POST", "/v1/users/me/identities/google/link", map[string]any{
		"code": "code-collision",
	}, map[string]string{"Authorization": "Bearer " + aliceTok})
	if noStateLink.Code != http.StatusUnauthorized {
		t.Fatalf("missing link state expected 401, got %d", noStateLink.Code)
	}

	// Forged link state must fail
	badStateLink := env.doPublic(t, "POST", "/v1/users/me/identities/google/link", map[string]any{
		"state": "forged-link-state",
		"code":  "code-collision",
	}, map[string]string{"Authorization": "Bearer " + aliceTok})
	if badStateLink.Code != http.StatusUnauthorized {
		t.Fatalf("forged link state expected 401, got %d", badStateLink.Code)
	}

	// Cross-user link state replay (using Carol's token with Alice's link state) must fail
	carolTok := decodeMap(t, goodCB)["tokens"].(map[string]any)["access_token"].(string)
	linkStartRes := env.doPublic(t, "GET", "/v1/users/me/identities/google/link/start", nil, map[string]string{"Authorization": "Bearer " + aliceTok})
	if linkStartRes.Code != http.StatusOK {
		t.Fatalf("link start expected 200, got %d: %s", linkStartRes.Code, linkStartRes.Body.String())
	}
	linkStartBody := decodeMap(t, linkStartRes)
	linkState := linkStartBody["state"].(string)
	if !strings.Contains(linkStartBody["authorization_url"].(string), "code_challenge_method=S256") {
		t.Fatal("expected S256 PKCE code_challenge in link authorization_url")
	}

	crossUserLink := env.doPublic(t, "POST", "/v1/users/me/identities/google/link", map[string]any{
		"state": linkState,
		"code":  "code-collision",
	}, map[string]string{"Authorization": "Bearer " + carolTok})
	if crossUserLink.Code != http.StatusUnauthorized {
		t.Fatalf("cross-user link state expected 401, got %d", crossUserLink.Code)
	}

	// Valid user completing link with unused link state (re-issue cleanly after failed cross-user attempt consumed/checked)
	linkStartRes2 := env.doPublic(t, "GET", "/v1/users/me/identities/google/link/start", nil, map[string]string{"Authorization": "Bearer " + aliceTok})
	linkState2 := decodeMap(t, linkStartRes2)["state"].(string)
	linkRes := env.doPublic(t, "POST", "/v1/users/me/identities/google/link", map[string]any{
		"state": linkState2,
		"code":  "code-collision",
	}, map[string]string{"Authorization": "Bearer " + aliceTok})
	if linkRes.Code != http.StatusCreated {
		t.Fatalf("explicit link expected 201, got %d: %s", linkRes.Code, linkRes.Body.String())
	}

	// Unverified external social email is rejected on social login
	unvStart := env.doPublic(t, "GET", "/v1/auth/social/google?client_id=crm-web", nil, nil)
	unvState := decodeMap(t, unvStart)["state"].(string)
	unvCB := env.doPublic(t, "GET", "/v1/auth/social/google/callback?state="+url.QueryEscape(unvState)+"&code=code-unverified", nil, nil)
	if unvCB.Code != http.StatusBadRequest {
		t.Fatalf("unverified external email expected 400, got %d: %s", unvCB.Code, unvCB.Body.String())
	}

	// Unlinking works for Alice (has password) and is blocked for Carol (passwordless social-only user)
	if carolUnlink := env.doPublic(t, "DELETE", "/v1/users/me/identities/google", nil, map[string]string{"Authorization": "Bearer " + carolTok}); carolUnlink.Code != http.StatusBadRequest {
		t.Fatalf("passwordless social-only unlink expected 400 lockout protection, got %d: %s", carolUnlink.Code, carolUnlink.Body.String())
	}
	if aliceUnlink := env.doPublic(t, "DELETE", "/v1/users/me/identities/google", nil, map[string]string{"Authorization": "Bearer " + aliceTok}); aliceUnlink.Code != http.StatusOK {
		t.Fatalf("Alice unlink expected 200, got %d: %s", aliceUnlink.Code, aliceUnlink.Body.String())
	}

	// Standard OAuth redirect handoff: response_mode=redirect -> 302 Location with one-time ?code= -> POST /v1/auth/social/exchange
	redirStart := env.doPublic(t, "GET", "/v1/auth/social/google?client_id=crm-web&redirect_uri=https://crm.org.internal/callback&response_mode=redirect", nil, nil)
	if redirStart.Code != http.StatusOK {
		t.Fatalf("redirect start expected 200, got %d: %s", redirStart.Code, redirStart.Body.String())
	}
	redirState := decodeMap(t, redirStart)["state"].(string)
	redirCB := env.doPublic(t, "GET", "/v1/auth/social/google/callback?state="+url.QueryEscape(redirState)+"&code=code-new", nil, nil)
	if redirCB.Code != http.StatusFound {
		t.Fatalf("response_mode=redirect callback expected 302, got %d: %s", redirCB.Code, redirCB.Body.String())
	}
	locURL, err := url.Parse(redirCB.Header().Get("Location"))
	if err != nil || locURL.Query().Get("code") == "" {
		t.Fatalf("expected Location redirect with ?code=..., got %q err=%v", redirCB.Header().Get("Location"), err)
	}
	handoffCode := locURL.Query().Get("code")
	exchRes := env.doPublic(t, "POST", "/v1/auth/social/exchange", map[string]any{
		"code":         handoffCode,
		"redirect_uri": "https://crm.org.internal/callback",
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)})
	if exchRes.Code != http.StatusOK || decodeMap(t, exchRes)["tokens"] == nil {
		t.Fatalf("social exchange expected 200 with tokens, got %d: %s", exchRes.Code, exchRes.Body.String())
	}
	// Replaying the one-time handoff code must fail
	if replayExch := env.doPublic(t, "POST", "/v1/auth/social/exchange", map[string]any{
		"code":         handoffCode,
		"redirect_uri": "https://crm.org.internal/callback",
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)}); replayExch.Code != http.StatusUnauthorized {
		t.Fatalf("replayed social handoff code expected 401, got %d", replayExch.Code)
	}

	// Verify EmailSender delivered reset + verification notifications out-of-band
	if len(env.emailRec.verifyEmails) == 0 || len(env.emailRec.resetEmails) == 0 {
		t.Fatalf("expected EmailSender to dispatch verification & reset emails, got verify=%v reset=%v", env.emailRec.verifyEmails, env.emailRec.resetEmails)
	}

	// Verify MFA + password AMR claims & token_use via introspection
	introAlice := decodeMap(t, env.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token": aliceTok,
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)}))
	if introAlice["token_use"] != "user" {
		t.Fatalf("expected token_use=user, got %v", introAlice["token_use"])
	}
	amrSlice, _ := introAlice["amr"].([]any)
	if len(amrSlice) < 2 || amrSlice[0] != "pwd" || amrSlice[1] != "mfa" {
		t.Fatalf("expected amr=[pwd mfa], got %v", introAlice["amr"])
	}

	// Verify Admin MFA reset removes Alice's MFA methods & invalidates active sessions
	adminResetRes := env.doAdmin(t, "POST", "/v1/admin/users/"+userID+"/mfa/reset", nil, adminHeaders)
	if adminResetRes.Code != http.StatusOK {
		t.Fatalf("admin mfa reset expected 200, got %d: %s", adminResetRes.Code, adminResetRes.Body.String())
	}
	if _, err := env.store.GetMFAMethod(context.Background(), userID, "totp"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("expected totp method to be removed after admin reset, err=%v", err)
	}
	if meAfterAdminReset := env.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + aliceTok}); meAfterAdminReset.Code != http.StatusUnauthorized {
		t.Fatalf("expected active JWT invalidated after admin MFA reset, got %d", meAfterAdminReset.Code)
	}

	// 6. Transactional Outbox Relay publishes events and never leaks secrets
	pub := &capturingPublisher{}
	relay := outbox.NewRelay(env.store, pub, observability.NewLogger(), 100)
	count, err := relay.ProcessOnce(context.Background())
	if err != nil || count == 0 {
		t.Fatalf("outbox relay failed: count=%d err=%v", count, err)
	}
	seenTypes := make(map[string]bool)
	for _, ev := range pub.events {
		seenTypes[ev.EventType] = true
		p := string(ev.Payload)
		if strings.Contains(p, "BrandNewPassword") || strings.Contains(p, totpSecret) || strings.Contains(p, resetTok) {
			t.Fatalf("outbox event %s leaked sensitive material: %s", ev.EventType, p)
		}
	}
	for _, expected := range []string{
		"user.mfa_enabled.v1",
		"user.mfa_recovery_code_used.v1",
		"user.identity_unlinked.v1",
		"user.email_verification_requested.v1",
		"user.password_reset_requested.v1",
		"user.password_changed.v1",
		"user.registered.v1",
		"user.login_succeeded.v1",
	} {
		if !seenTypes[expected] {
			t.Fatalf("expected outbox event %q to be published, got %v", expected, seenTypes)
		}
	}
}

type failingPublisher struct {
	calls int
}

func (f *failingPublisher) Publish(_ context.Context, _ identity.OutboxEvent) error {
	f.calls++
	return errors.New("broker unavailable")
}

func (f *failingPublisher) Close() error { return nil }

func TestOutboxRelay_BackoffAndDeadLetter(t *testing.T) {
	store := memory.NewStore()
	pub := &failingPublisher{}
	relay := outbox.NewRelay(store, pub, observability.NewLogger(), 10)
	relay.SetRetryPolicy(50*time.Millisecond, 2)

	ctx := context.Background()
	now := time.Now().UTC()
	if err := store.InsertOutboxEvent(ctx, identity.OutboxEvent{
		ID:          "ev-poison-1",
		EventType:   "user.registered.v1",
		AggregateID: "u-1",
		Payload:     []byte(`{"user_id":"u-1"}`),
		Status:      "pending",
		NextRetryAt: now,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertOutboxEvent: %v", err)
	}

	// Attempt 1 fails -> next_retry_at set into the future (~10s), so immediate poll picks 0
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce 1: %v", err)
	}
	if pub.calls != 1 {
		t.Fatalf("expected 1 publish call, got %d", pub.calls)
	}
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce immediate retry: %v", err)
	}
	if pub.calls != 1 {
		t.Fatalf("expected backoff to prevent immediate re-pick, calls=%d", pub.calls)
	}

	// Force MarkOutboxFailed one more time at maxAttempts=2 -> transitions to dead_letter
	if err := store.MarkOutboxFailed(ctx, "ev-poison-1", "broker unavailable", 2); err != nil {
		t.Fatalf("MarkOutboxFailed: %v", err)
	}
	locked, err := store.FetchAndLockOutboxBatch(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("FetchAndLockOutboxBatch: %v", err)
	}
	if len(locked) != 0 {
		t.Fatalf("expected dead_letter event not to be leased, got %d", len(locked))
	}
}

func TestChallengeCache_AtomicConsume(t *testing.T) {
	c := cache.NewMemoryCache()
	ctx := context.Background()
	ch := identity.AuthChallenge{
		ID:            "ch-atomic-1",
		ChallengeType: identity.ChallengeMFA,
		TokenHash:     "hash-atomic-1",
		MaxAttempts:   5,
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
	}
	if err := c.PutChallenge(ctx, ch, time.Minute); err != nil {
		t.Fatalf("PutChallenge: %v", err)
	}

	var wg sync.WaitGroup
	wins := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, won, err := c.ConsumeChallenge(ctx, identity.ChallengeMFA, "hash-atomic-1")
			wins <- (err == nil && won)
		}()
	}
	wg.Wait()
	close(wins)

	successCount := 0
	for won := range wins {
		if won {
			successCount++
		}
	}
	if successCount != 1 {
		t.Fatalf("expected exactly 1 atomic ConsumeChallenge winner, got %d", successCount)
	}
}

func TestMFA_FiveMinuteTOTPWindow(t *testing.T) {
	env := newPhase2Env(t)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := env.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":   "win-web",
		"name":        "Window Web",
		"client_type": "confidential",
		"auth_method": "client_secret_basic",
	}, adminHeaders)
	cSecret := decodeMap(t, cRes)["client_secret"].(string)

	env.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "bob@org.internal",
		"password":     "StrongPassphrase!2026",
		"display_name": "Bob",
	}, adminHeaders)

	login1 := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "bob@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("win-web", cSecret)})
	access1 := decodeMap(t, login1)["tokens"].(map[string]any)["access_token"].(string)

	enrollRes := env.doPublic(t, "POST", "/v1/auth/mfa/enroll", nil, map[string]string{"Authorization": "Bearer " + access1})
	if enrollRes.Code != http.StatusOK {
		t.Fatalf("enroll expected 200, got %d", enrollRes.Code)
	}
	enrollBody := decodeMap(t, enrollRes)
	if sec, _ := enrollBody["valid_window_seconds"].(float64); sec != 300 {
		t.Fatalf("expected valid_window_seconds=300, got %v", enrollBody["valid_window_seconds"])
	}
	secret := enrollBody["secret"].(string)

	// Confirm using a code generated 4 minutes ago (within the 5m validity window)
	now := time.Now().UTC()
	code4mAgo, err := totp.GenerateCode(secret, now.Add(-4*time.Minute))
	if err != nil {
		t.Fatalf("GenerateCode(-4m): %v", err)
	}
	confirmRes := env.doPublic(t, "POST", "/v1/auth/mfa/confirm", map[string]any{
		"code": code4mAgo,
	}, map[string]string{"Authorization": "Bearer " + access1})
	if confirmRes.Code != http.StatusOK {
		t.Fatalf("confirm with 4m-old code expected 200, got %d: %s", confirmRes.Code, confirmRes.Body.String())
	}

	// Next login rejects 6m-old code (expired) and accepts 2m-old code (within 5m & monotonically newer)
	login2 := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "bob@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("win-web", cSecret)})
	chalTok := decodeMap(t, login2)["mfa_challenge_token"].(string)

	code6mAgo, _ := totp.GenerateCode(secret, now.Add(-6*time.Minute))
	if expiredRes := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
		"mfa_challenge_token": chalTok,
		"code":                code6mAgo,
	}, map[string]string{"Authorization": basicAuthHeader("win-web", cSecret)}); expiredRes.Code != http.StatusUnauthorized {
		t.Fatalf("6m-old TOTP code expected 401, got %d", expiredRes.Code)
	}

	code2mAgo, _ := totp.GenerateCode(secret, now.Add(-2*time.Minute))
	if okRes := env.doPublic(t, "POST", "/v1/auth/mfa/verify", map[string]any{
		"mfa_challenge_token": chalTok,
		"code":                code2mAgo,
	}, map[string]string{"Authorization": basicAuthHeader("win-web", cSecret)}); okRes.Code != http.StatusOK {
		t.Fatalf("2m-old TOTP code within 5m window expected 200, got %d: %s", okRes.Code, okRes.Body.String())
	}
}

func TestSocial_JWKSRefreshOnRotationAndAudienceAZP(t *testing.T) {
	k1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key 1: %v", err)
	}
	k2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key 2: %v", err)
	}

	var mu sync.Mutex
	serveK2 := false
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		rotated := serveK2
		mu.Unlock()
		set := jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{
				{Key: &k1.PublicKey, KeyID: "key-1", Algorithm: "RS256", Use: "sig"},
			},
		}
		if rotated {
			set = jose.JSONWebKeySet{
				Keys: []jose.JSONWebKey{
					{Key: &k2.PublicKey, KeyID: "key-2", Algorithm: "RS256", Use: "sig"},
				},
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	defer jwksSrv.Close()

	prov := social.NewOIDCProvider(config.SocialProviderConfig{
		Name:      "google",
		IssuerURL: "https://accounts.example.com",
		JWKSURL:   jwksSrv.URL,
		ClientID:  "iam-client-1",
	}, jwksSrv.Client())

	signIDToken := func(key *rsa.PrivateKey, kid string, aud any, azp string) string {
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.RS256, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid),
		)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		claims := map[string]any{
			"iss":            "https://accounts.example.com",
			"sub":            "sub-123",
			"aud":            aud,
			"exp":            time.Now().UTC().Add(5 * time.Minute).Unix(),
			"nonce":          "nonce-xyz",
			"email":          "user@org.internal",
			"email_verified": "true",
		}
		if azp != "" {
			claims["azp"] = azp
		}
		tok, err := josejwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		return tok
	}

	// Warm JWKS cache with key-1
	tok1 := signIDToken(k1, "key-1", "iam-client-1", "")
	ext1, err := prov.VerifyIDToken(context.Background(), tok1, "nonce-xyz")
	if err != nil || !ext1.EmailVerified || ext1.Subject != "sub-123" {
		t.Fatalf("VerifyIDToken with key-1 failed: ext=%+v err=%v", ext1, err)
	}

	// Rotate upstream JWKS to key-2 immediately (cache still warm for 5m) -> kid miss triggers refresh
	mu.Lock()
	serveK2 = true
	mu.Unlock()
	tok2 := signIDToken(k2, "key-2", []string{"iam-client-1", "other-app"}, "iam-client-1")
	if _, err := prov.VerifyIDToken(context.Background(), tok2, "nonce-xyz"); err != nil {
		t.Fatalf("VerifyIDToken after key rotation expected auto JWKS refresh, got: %v", err)
	}

	// Multi-audience token missing azp must be rejected per OIDC Core §3.1.3.7
	tokNoAZP := signIDToken(k2, "key-2", []string{"iam-client-1", "other-app"}, "")
	if _, err := prov.VerifyIDToken(context.Background(), tokNoAZP, "nonce-xyz"); err == nil {
		t.Fatal("expected multi-audience ID token without azp to fail")
	}
}

func TestAdminOutboxDeadLetterAndRequeue(t *testing.T) {
	env := newPhase2Env(t)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}
	ctx := context.Background()
	now := time.Now().UTC()

	if err := env.store.InsertOutboxEvent(ctx, identity.OutboxEvent{
		ID:          "ev-dlq-1",
		EventType:   "user.registered.v1",
		AggregateID: "u-dlq",
		Payload:     []byte(`{"user_id":"u-dlq"}`),
		Status:      "pending",
		NextRetryAt: now,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertOutboxEvent: %v", err)
	}
	if err := env.store.MarkOutboxFailed(ctx, "ev-dlq-1", "kafka down", 1); err != nil {
		t.Fatalf("MarkOutboxFailed: %v", err)
	}

	dlqList := env.doAdmin(t, "GET", "/v1/admin/outbox/dead-letter", nil, adminHeaders)
	if dlqList.Code != http.StatusOK {
		t.Fatalf("GET dead-letter expected 200, got %d", dlqList.Code)
	}
	items := decodeMap(t, dlqList)["dead_letter_events"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 dead-letter event, got %d", len(items))
	}

	requeue := env.doAdmin(t, "POST", "/v1/admin/outbox/ev-dlq-1/requeue", nil, adminHeaders)
	if requeue.Code != http.StatusOK {
		t.Fatalf("POST requeue expected 200, got %d: %s", requeue.Code, requeue.Body.String())
	}

	batch, err := env.store.FetchAndLockOutboxBatch(ctx, 10, time.Minute)
	if err != nil || len(batch) != 1 || batch[0].ID != "ev-dlq-1" {
		t.Fatalf("expected requeued event to be leased again, batch=%+v err=%v", batch, err)
	}
}

func TestOAuth21_AuthorizationCodePKCE_DefaultScopes_And_StepUp(t *testing.T) {
	env := newPhase2Env(t)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Register public SPA client supporting authorization_code + refresh_token with least-privilege default_scopes
	spaRes := env.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "spa-portal",
		"name":                "Portal SPA",
		"client_type":         "public",
		"auth_method":         "none",
		"allowed_grant_types": []string{"password", "authorization_code", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile", "billing:write"},
		"default_scopes":      []string{"openid", "profile"},
		"allowed_audiences":   []string{"portal-api"},
		"redirect_uris":       []string{"https://portal.org.internal/callback"},
	}, adminHeaders)
	if spaRes.Code != http.StatusCreated {
		t.Fatalf("create SPA client expected 201, got %d: %s", spaRes.Code, spaRes.Body.String())
	}

	uRes := env.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "dana@org.internal",
		"password":     "StrongPassphrase!2026",
		"display_name": "Dana",
	}, adminHeaders)
	danaID := decodeMap(t, uRes)["id"].(string)

	// Omitting scope grants ONLY default_scopes (openid profile), NOT billing:write
	loginRes := env.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "spa-portal",
		"email":     "dana@org.internal",
		"password":  "StrongPassphrase!2026",
	}, nil)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("SPA login expected 200, got %d: %s", loginRes.Code, loginRes.Body.String())
	}
	toks := decodeMap(t, loginRes)["tokens"].(map[string]any)
	if toks["scope"] != "openid profile" {
		t.Fatalf("expected least-privilege default scope 'openid profile', got %q", toks["scope"])
	}
	userAccess := toks["access_token"].(string)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier-2026"
	challenge := social.ComputePKCEChallengeS256(verifier)

	// Reject plain PKCE
	if plainRes := env.doPublic(t, "POST", "/v1/oauth/authorize", map[string]any{
		"client_id":             "spa-portal",
		"redirect_uri":          "https://portal.org.internal/callback",
		"code_challenge":        challenge,
		"code_challenge_method": "plain",
	}, map[string]string{"Authorization": "Bearer " + userAccess}); plainRes.Code != http.StatusBadRequest {
		t.Fatalf("plain PKCE expected 400, got %d", plainRes.Code)
	}

	// Valid S256 authorize
	authzRes := env.doPublic(t, "POST", "/v1/oauth/authorize", map[string]any{
		"client_id":             "spa-portal",
		"redirect_uri":          "https://portal.org.internal/callback",
		"scope":                 "openid billing:write",
		"state":                 "xyz-state",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}, map[string]string{"Authorization": "Bearer " + userAccess})
	if authzRes.Code != http.StatusOK {
		t.Fatalf("authorize expected 200, got %d: %s", authzRes.Code, authzRes.Body.String())
	}
	authzCode := decodeMap(t, authzRes)["code"].(string)

	// Wrong PKCE verifier via application/x-www-form-urlencoded fails
	badForm := url.Values{}
	badForm.Set("grant_type", "authorization_code")
	badForm.Set("client_id", "spa-portal")
	badForm.Set("code", authzCode)
	badForm.Set("redirect_uri", "https://portal.org.internal/callback")
	badForm.Set("code_verifier", strings.Repeat("a", 50))
	badFormReq := httptest.NewRequest("POST", "/v1/oauth/token", strings.NewReader(badForm.Encode()))
	badFormReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badFormReq.RemoteAddr = "192.0.2.10:12345"
	badFormRec := httptest.NewRecorder()
	env.publicHandler.ServeHTTP(badFormRec, badFormReq)
	if badFormRec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code_verifier expected 401, got %d: %s", badFormRec.Code, badFormRec.Body.String())
	}

	// Re-issue code & exchange with valid verifier over form-urlencoded
	authzRes2 := env.doPublic(t, "POST", "/v1/oauth/authorize", map[string]any{
		"client_id":             "spa-portal",
		"redirect_uri":          "https://portal.org.internal/callback",
		"scope":                 "openid billing:write",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}, map[string]string{"Authorization": "Bearer " + userAccess})
	authzCode2 := decodeMap(t, authzRes2)["code"].(string)

	goodForm := url.Values{}
	goodForm.Set("grant_type", "authorization_code")
	goodForm.Set("client_id", "spa-portal")
	goodForm.Set("code", authzCode2)
	goodForm.Set("redirect_uri", "https://portal.org.internal/callback")
	goodForm.Set("code_verifier", verifier)
	goodFormReq := httptest.NewRequest("POST", "/v1/oauth/token", strings.NewReader(goodForm.Encode()))
	goodFormReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodFormReq.RemoteAddr = "192.0.2.10:12345"
	goodFormRec := httptest.NewRecorder()
	env.publicHandler.ServeHTTP(goodFormRec, goodFormReq)
	if goodFormRec.Code != http.StatusOK {
		t.Fatalf("valid PKCE form exchange expected 200, got %d: %s", goodFormRec.Code, goodFormRec.Body.String())
	}
	exchToks := decodeMap(t, goodFormRec)
	if exchToks["access_token"] == nil || exchToks["refresh_token"] == nil || exchToks["scope"] != "openid billing:write" {
		t.Fatalf("unexpected OAuth 2.1 token response: %+v", exchToks)
	}

	// Step-up check: mint a non-MFA token when MFA is active -> social link/start must reject with 403 step_up_required
	env.socialReg.Register("google", &mockSocialProvider{userByCode: map[string]*social.ExternalUser{}})
	enrollRes := env.doPublic(t, "POST", "/v1/auth/mfa/enroll", nil, map[string]string{"Authorization": "Bearer " + userAccess})
	totpSec := decodeMap(t, enrollRes)["secret"].(string)
	code1, _ := totp.GenerateCode(totpSec, time.Now().UTC())
	if conf := env.doPublic(t, "POST", "/v1/auth/mfa/confirm", map[string]any{"code": code1}, map[string]string{"Authorization": "Bearer " + userAccess}); conf.Code != http.StatusOK {
		t.Fatalf("mfa confirm expected 200, got %d", conf.Code)
	}
	// userAccess was issued BEFORE MFA (amr=[pwd] without mfa), so step-up rejects 403 without MFA code!
	staleSession, err := env.store.CreateSession(context.Background(), identity.UserSession{
		UserID:     danaID,
		ClientUUID: decodeMap(t, spaRes)["client"].(map[string]any)["id"].(string),
		ClientID:   "spa-portal",
		AMR:        []string{"pwd"},
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	nonMFATok, _, _ := env.jwtSvc.IssueAccessTokenWithContext(danaID, "spa-portal", staleSession.ID, "user", []string{"pwd"}, nil, "openid", []string{"user"}, 5*time.Minute)
	if stepUpFail := env.doPublic(t, "GET", "/v1/users/me/identities/google/link/start", nil, map[string]string{"Authorization": "Bearer " + nonMFATok}); stepUpFail.Code != http.StatusForbidden {
		t.Fatalf("expected 403 step_up_required for non-MFA token on social link, got %d: %s", stepUpFail.Code, stepUpFail.Body.String())
	}
}

type brokenCache struct{}

func (b brokenCache) Allow(_ context.Context, _ string, _ int, _ time.Duration) (bool, int, error) {
	return false, 0, errors.New("redis connection refused")
}
func (b brokenCache) Reset(_ context.Context, _ string) error {
	return errors.New("redis connection refused")
}
func (b brokenCache) IsLockedOut(_ context.Context, _ string) (bool, time.Duration, error) {
	return false, 0, errors.New("redis connection refused")
}
func (b brokenCache) RecordFailureAndMaybeLockout(_ context.Context, _ string, _ int, _, _ time.Duration) (bool, error) {
	return false, errors.New("redis connection refused")
}
func (b brokenCache) ClearLockout(_ context.Context, _ string) error {
	return errors.New("redis connection refused")
}

func TestResilientLimiter_FallbackOnPrimaryError(t *testing.T) {
	rl := cache.NewResilientLimiter(brokenCache{}, brokenCache{}, observability.NewLogger())
	ctx := context.Background()

	// Must fail over to local limiter instead of failing open when Redis errors
	for i := 0; i < 3; i++ {
		ok, _, err := rl.Allow(ctx, "login:ip:1.2.3.4", 3, time.Minute)
		if err != nil || !ok {
			t.Fatalf("fallback attempt %d expected allowed, ok=%v err=%v", i+1, ok, err)
		}
	}
	if ok, _, _ := rl.Allow(ctx, "login:ip:1.2.3.4", 3, time.Minute); ok {
		t.Fatal("expected local fallback limiter to block 4th attempt during Redis outage")
	}
	locked, _ := rl.RecordFailureAndMaybeLockout(ctx, "user@org.internal", 1, time.Minute, time.Minute)
	if !locked {
		t.Fatal("expected local fallback lockout to trigger during Redis outage")
	}
}
