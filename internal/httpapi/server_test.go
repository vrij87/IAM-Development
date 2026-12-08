package httpapi_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/org/identity-service/internal/authentication"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/httpapi"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/mfa"
	"github.com/org/identity-service/internal/pats"
	"github.com/org/identity-service/internal/rbac"
	"github.com/org/identity-service/internal/recovery"
	"github.com/org/identity-service/internal/sessions"
	"github.com/org/identity-service/internal/social"
	"github.com/org/identity-service/internal/store/memory"
	"github.com/org/identity-service/internal/tokens"
	"github.com/org/identity-service/internal/users"
	"github.com/org/identity-service/internal/webauthn"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/org/identity-service/pkg/middleware"
	"github.com/org/identity-service/pkg/observability"
)

const (
	testAdminSecret = "test-admin-secret"
	testKEKHex      = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	testMFAKEKHex   = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
)

type testHarness struct {
	publicHandler http.Handler
	adminHandler  http.Handler
}

func newTestHarness(t *testing.T, regMode string, storeOverride identity.Store, trustedProxies ...string) *testHarness {
	return newTestHarnessWithOptions(t, regMode, storeOverride, nil, trustedProxies...)
}

func newTestHarnessWithOptions(t *testing.T, regMode string, storeOverride identity.Store, optMutator func(*httpapi.ServerOptions), trustedProxies ...string) *testHarness {
	t.Helper()
	var store identity.Store = memory.NewStore()
	if storeOverride != nil {
		store = storeOverride
	}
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

	proxyResolver, err := middleware.NewTrustedProxyResolver(trustedProxies)
	if err != nil {
		t.Fatalf("NewTrustedProxyResolver: %v", err)
	}

	jwtSvc := jwt.NewTokenService("https://identity.internal", km)
	clientSvc := clients.NewService(store, memCache, memCache, th)
	clientSvc.SetRevocationCache(memCache)
	userSvc := users.NewService(store, ph, th, memCache, 10*time.Minute)
	sessionSvc := sessions.NewService(store, memCache, 24*time.Hour, 10*time.Minute)
	tokenSvc := tokens.NewService(store, memCache, jwtSvc, th, 10*time.Minute, 24*time.Hour)
	mfaSvc := mfa.NewService(store, memCache, envCipher, th, "Org IAM Test", 8, 24*time.Hour, 10*time.Minute, 30*time.Second, 5*time.Minute)
	recoverySvc := recovery.NewService(store, ph, th, memCache, memCache, 15*time.Minute, 24*time.Hour, 24*time.Hour, 10*time.Minute)
	socialReg := social.NewRegistry(nil)

	authSvc, err := authentication.NewService(
		store,
		clientSvc,
		sessionSvc,
		tokenSvc,
		mfaSvc,
		socialReg,
		ph,
		th,
		envCipher,
		memCache,
		memCache,
		memCache,
		authentication.RateLimitPolicy{
			PairMaxAttempts:    5,
			AccountMaxAttempts: 8,
			IPMaxAttempts:      12,
			Window:             15 * time.Minute,
			LockoutDuration:    5 * time.Minute,
		},
		authentication.Phase2Policy{
			MFAChallengeTTL:         5 * time.Minute,
			MFAChallengeMaxAttempts: 5,
			SocialStateTTL:          10 * time.Minute,
		},
	)
	if err != nil {
		t.Fatalf("authentication.NewService: %v", err)
	}

	srvOpts := httpapi.ServerOptions{
		RegistrationMode:   regMode,
		RegRateLimitMax:    5,
		RegRateLimitWindow: time.Hour,
		InviteTTL:          time.Hour,
		AdminMaxAttempts:   100,
		AdminWindow:        time.Minute,
		AdminSecret:        testAdminSecret,
	}
	if optMutator != nil {
		optMutator(&srvOpts)
	}
	srv := httpapi.NewServer(
		observability.NewLogger(),
		store,
		memCache,
		authSvc,
		userSvc,
		clientSvc,
		sessionSvc,
		tokenSvc,
		mfaSvc,
		recoverySvc,
		km,
		proxyResolver,
		srvOpts,
	)
	rbacSvc := rbac.NewService(store, memCache, 10*time.Minute)
	srv.SetRBACService(rbacSvc)
	srv.SetPATService(pats.NewService(store, th, 90*24*time.Hour))
	srv.SetWebAuthnService(webauthn.NewService(store, clientSvc, sessionSvc, tokenSvc, th, memCache, webauthn.Config{
		RPID:           "identity.internal",
		RPName:         "Organization Identity",
		AllowedOrigins: []string{"https://identity.internal", "http://localhost:8080"},
	}))
	return &testHarness{
		publicHandler: srv.Handler(),
		adminHandler:  srv.AdminHandler(),
	}
}

func basicAuthHeader(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func doReq(t *testing.T, handler http.Handler, method, path string, body any, headers map[string]string, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func (h *testHarness) doPublic(t *testing.T, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	return doReq(t, h.publicHandler, method, path, body, headers, "192.0.2.10:12345")
}

func (h *testHarness) doPublicFrom(t *testing.T, method, path string, body any, headers map[string]string, remoteAddr string) *httptest.ResponseRecorder {
	return doReq(t, h.publicHandler, method, path, body, headers, remoteAddr)
}

func (h *testHarness) doAdmin(t *testing.T, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	return doReq(t, h.adminHandler, method, path, body, headers, "127.0.0.1:54321")
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response (%d): %v body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func TestPhase1_FullLifecycleAndSecurityControls(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret, "X-Admin-Actor": "sec-ops-lead"}

	// 0. Readiness probe & verify admin endpoints are NOT exposed on public listener
	readyRes := h.doPublic(t, "GET", "/readyz", nil, nil)
	if readyRes.Code != http.StatusOK {
		t.Fatalf("/readyz expected 200, got %d", readyRes.Code)
	}
	if pubAdmin := h.doPublic(t, "GET", "/v1/admin/clients", nil, adminHeaders); pubAdmin.Code != http.StatusNotFound {
		t.Fatalf("admin endpoint must not be exposed on public handler, got %d", pubAdmin.Code)
	}

	// 1. Register confidential web client (crm-web using client_secret_post),
	//    public mobile client (mobile-app), and M2M client (trading-api using client_secret_basic)
	crmRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "crm-web",
		"name":                "CRM Web",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile", "email"},
		"allowed_audiences":   []string{"crm-api"},
	}, adminHeaders)
	if crmRes.Code != http.StatusCreated {
		t.Fatalf("create crm-web expected 201, got %d: %s", crmRes.Code, crmRes.Body.String())
	}
	crmSecret := decodeMap(t, crmRes)["client_secret"].(string)

	mobileRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "mobile-app",
		"name":                "Mobile App",
		"client_type":         "public",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile"},
	}, adminHeaders)
	if mobileRes.Code != http.StatusCreated {
		t.Fatalf("create mobile-app expected 201, got %d", mobileRes.Code)
	}
	if _, hasSecret := decodeMap(t, mobileRes)["client_secret"]; hasSecret {
		t.Fatal("public client must not have a client_secret")
	}

	tradingRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "trading-api",
		"name":                "Trading Service",
		"client_type":         "confidential",
		"auth_method":         "client_secret_basic",
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"trades:read"},
		"allowed_audiences":   []string{"settlement-api"},
	}, adminHeaders)
	if tradingRes.Code != http.StatusCreated {
		t.Fatalf("create trading-api expected 201, got %d", tradingRes.Code)
	}
	tradingSecret := decodeMap(t, tradingRes)["client_secret"].(string)

	// 2. Public self-registration must be blocked in admin_only mode; admin provisioning succeeds
	blockedReg := h.doPublic(t, "POST", "/v1/auth/register", map[string]any{
		"email":    "rogue@external.com",
		"password": "StrongPassphrase!2026",
	}, nil)
	if blockedReg.Code != http.StatusForbidden {
		t.Fatalf("public register in admin_only mode expected 403, got %d", blockedReg.Code)
	}

	regRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "Alice.Admin@Org.Internal",
		"password":     "StrongPassphrase!2026",
		"display_name": "Alice Admin",
	}, adminHeaders)
	if regRes.Code != http.StatusCreated {
		t.Fatalf("admin user create expected 201, got %d: %s", regRes.Code, regRes.Body.String())
	}
	userID := decodeMap(t, regRes)["id"].(string)

	// 3. Enforce auth_method: crm-web is client_secret_post, so Basic auth must be rejected
	wrongAuthRes := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "alice.admin@org.internal",
		"password": "StrongPassphrase!2026",
	}, map[string]string{"Authorization": basicAuthHeader("crm-web", crmSecret)})
	if wrongAuthRes.Code != http.StatusUnauthorized {
		t.Fatalf("wrong auth_method expected 401, got %d", wrongAuthRes.Code)
	}

	// Login via crm-web with client_secret_post
	loginRes := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "crm-web",
		"client_secret": crmSecret,
		"email":         "alice.admin@org.internal",
		"password":      "StrongPassphrase!2026",
		"scope":         "openid profile",
		"device_label":  "Work Laptop",
	}, nil)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", loginRes.Code, loginRes.Body.String())
	}
	loginBody := decodeMap(t, loginRes)
	tokMap := loginBody["tokens"].(map[string]any)
	access1 := tokMap["access_token"].(string)
	refresh1 := tokMap["refresh_token"].(string)

	// 4. Access /v1/users/me and verify JWKS endpoint
	meRes := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + access1})
	if meRes.Code != http.StatusOK {
		t.Fatalf("/v1/users/me expected 200, got %d: %s", meRes.Code, meRes.Body.String())
	}
	jwksRes := h.doPublic(t, "GET", "/.well-known/jwks.json", nil, nil)
	if jwksRes.Code != http.StatusOK {
		t.Fatalf("jwks expected 200, got %d", jwksRes.Code)
	}

	// 5. Client impersonation check: mobile-app cannot use crm-web's refresh token
	impRes := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id":     "mobile-app",
		"refresh_token": refresh1,
	}, nil)
	if impRes.Code != http.StatusUnauthorized {
		t.Fatalf("cross-client refresh expected 401, got %d", impRes.Code)
	}

	// 6. Refresh token rotation
	refRes := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id":     "crm-web",
		"client_secret": crmSecret,
		"refresh_token": refresh1,
	}, nil)
	if refRes.Code != http.StatusOK {
		t.Fatalf("refresh expected 200, got %d: %s", refRes.Code, refRes.Body.String())
	}
	refresh2 := decodeMap(t, refRes)["refresh_token"].(string)
	if refresh2 == refresh1 {
		t.Fatal("expected refresh token rotation to issue a new token")
	}

	// 7. Refresh token REPLAY / REUSE detection: replaying refresh1 must revoke family + session!
	replayRes := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id":     "crm-web",
		"client_secret": crmSecret,
		"refresh_token": refresh1,
	}, nil)
	if replayRes.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh expected 401, got %d", replayRes.Code)
	}

	// Subsequent use of refresh2 must also be blocked because the entire family was compromised & revoked!
	afterReplayRes := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id":     "crm-web",
		"client_secret": crmSecret,
		"refresh_token": refresh2,
	}, nil)
	if afterReplayRes.Code != http.StatusUnauthorized {
		t.Fatalf("refresh2 after reuse detection expected 401, got %d", afterReplayRes.Code)
	}

	// Existing access1 tied to the compromised session must fail /v1/users/me!
	meAfterReplay := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + access1})
	if meAfterReplay.Code != http.StatusUnauthorized {
		t.Fatalf("access token after session revocation expected 401, got %d", meAfterReplay.Code)
	}

	// 8. Client secret rotation
	rotRes := h.doAdmin(t, "POST", "/v1/admin/clients/crm-web/secrets/rotate", map[string]any{"revoke_previous": true}, adminHeaders)
	if rotRes.Code != http.StatusOK {
		t.Fatalf("rotate secret expected 200, got %d", rotRes.Code)
	}
	newCrmSecret := decodeMap(t, rotRes)["client_secret"].(string)

	// Old secret must fail login
	oldSecLogin := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "crm-web",
		"client_secret": crmSecret,
		"email":         "alice.admin@org.internal",
		"password":      "StrongPassphrase!2026",
	}, nil)
	if oldSecLogin.Code != http.StatusUnauthorized {
		t.Fatalf("login with rotated-out secret expected 401, got %d", oldSecLogin.Code)
	}

	// New secret succeeds
	newSecLogin := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "crm-web",
		"client_secret": newCrmSecret,
		"email":         "alice.admin@org.internal",
		"password":      "StrongPassphrase!2026",
	}, nil)
	if newSecLogin.Code != http.StatusOK {
		t.Fatalf("login with new secret expected 200, got %d", newSecLogin.Code)
	}
	access2 := decodeMap(t, newSecLogin)["tokens"].(map[string]any)["access_token"].(string)

	// 9. Logout revokes current session & JTI immediately
	logoutRes := h.doPublic(t, "POST", "/v1/auth/logout", nil, map[string]string{"Authorization": "Bearer " + access2})
	if logoutRes.Code != http.StatusOK {
		t.Fatalf("logout expected 200, got %d", logoutRes.Code)
	}
	meAfterLogout := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + access2})
	if meAfterLogout.Code != http.StatusUnauthorized {
		t.Fatalf("access token after logout expected 401, got %d", meAfterLogout.Code)
	}

	// 10. M2M client_credentials grant using client_secret_basic (and reject dual auth)
	dualAuthRes := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
		"client_id":     "trading-api",
		"client_secret": tradingSecret,
		"scope":         "trades:read",
	}, map[string]string{"Authorization": basicAuthHeader("trading-api", tradingSecret)})
	if dualAuthRes.Code != http.StatusUnauthorized {
		t.Fatalf("multiple auth methods expected 401, got %d", dualAuthRes.Code)
	}

	m2mRes := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
		"scope": "trades:read",
	}, map[string]string{"Authorization": basicAuthHeader("trading-api", tradingSecret)})
	if m2mRes.Code != http.StatusOK {
		t.Fatalf("client_credentials expected 200, got %d: %s", m2mRes.Code, m2mRes.Body.String())
	}
	m2mToken := decodeMap(t, m2mRes)["access_token"].(string)
	introRes := h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token": m2mToken,
	}, map[string]string{"Authorization": basicAuthHeader("trading-api", tradingSecret)})
	introMap := decodeMap(t, introRes)
	if active, _ := introMap["active"].(bool); !active || introMap["token_use"] != "m2m" {
		t.Fatalf("expected active m2m token in introspection, got %+v", introMap)
	}

	// M2M service token must be blocked from interactive user endpoints (403)
	if m2mOnUser := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + m2mToken}); m2mOnUser.Code != http.StatusForbidden {
		t.Fatalf("M2M token on /v1/users/me expected 403, got %d: %s", m2mOnUser.Code, m2mOnUser.Body.String())
	}

	// Unrelated client (crm-web) must not be allowed to introspect trading-api's M2M token
	crossIntro := h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"client_id":     "crm-web",
		"client_secret": newCrmSecret,
		"token":         m2mToken,
	}, nil)
	if active, _ := decodeMap(t, crossIntro)["active"].(bool); active {
		t.Fatal("expected cross-client introspection without audience/scope permission to return active=false")
	}

	// Disabling trading-api immediately invalidates its live M2M access tokens (verified via gateway w/ iam:introspect)
	gwRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "api-gateway",
		"name":                "API Gateway",
		"client_type":         "confidential",
		"auth_method":         "client_secret_basic",
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"iam:introspect"},
	}, adminHeaders)
	gwSecret := decodeMap(t, gwRes)["client_secret"].(string)

	if activeBefore, _ := decodeMap(t, h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token": m2mToken,
	}, map[string]string{"Authorization": basicAuthHeader("api-gateway", gwSecret)}))["active"].(bool); !activeBefore {
		t.Fatal("expected gateway with iam:introspect to see active M2M token before disable")
	}

	if disRes := h.doAdmin(t, "POST", "/v1/admin/clients/trading-api/disable", nil, adminHeaders); disRes.Code != http.StatusOK {
		t.Fatalf("disable client expected 200, got %d", disRes.Code)
	}
	if activeAfter, _ := decodeMap(t, h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token": m2mToken,
	}, map[string]string{"Authorization": basicAuthHeader("api-gateway", gwSecret)}))["active"].(bool); activeAfter {
		t.Fatal("expected disabling trading-api to invalidate live M2M token immediately")
	}

	// 11. Signing key rotation updates JWKS
	keyRotRes := h.doAdmin(t, "POST", "/v1/admin/keys/rotate", nil, adminHeaders)
	if keyRotRes.Code != http.StatusOK {
		t.Fatalf("signing key rotation expected 200, got %d", keyRotRes.Code)
	}
	jwksAfter := decodeMap(t, h.doPublic(t, "GET", "/.well-known/jwks.json", nil, nil))
	if len(jwksAfter["keys"].([]any)) != 2 {
		t.Fatalf("expected 2 JWKS keys after rotation, got %v", jwksAfter["keys"])
	}

	// 12. Admin suspending user revokes sessions, invalidates existing access JWT via user_revoked_after,
	//     and returns generic 401 on login (preventing suspended-account password oracle)
	freshLogin := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "crm-web",
		"client_secret": newCrmSecret,
		"email":         "alice.admin@org.internal",
		"password":      "StrongPassphrase!2026",
	}, nil)
	if freshLogin.Code != http.StatusOK {
		t.Fatalf("fresh login expected 200, got %d", freshLogin.Code)
	}
	accessBeforeSuspend := decodeMap(t, freshLogin)["tokens"].(map[string]any)["access_token"].(string)

	suspRes := h.doAdmin(t, "POST", "/v1/admin/users/"+userID+"/status", map[string]any{
		"status": "suspended",
		"reason": "security review",
	}, adminHeaders)
	if suspRes.Code != http.StatusOK {
		t.Fatalf("suspend user expected 200, got %d", suspRes.Code)
	}

	meAfterSuspend := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + accessBeforeSuspend})
	if meAfterSuspend.Code != http.StatusUnauthorized {
		t.Fatalf("existing access token after user suspension expected 401, got %d", meAfterSuspend.Code)
	}

	suspLogin := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "crm-web",
		"client_secret": newCrmSecret,
		"email":         "alice.admin@org.internal",
		"password":      "StrongPassphrase!2026",
	}, nil)
	if suspLogin.Code != http.StatusUnauthorized {
		t.Fatalf("suspended user login expected generic 401 (no status oracle), got %d", suspLogin.Code)
	}
}

func TestPhase1_SprayingLockoutInviteOpenRegAndErrorSanitization(t *testing.T) {
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	t.Run("distributed_account_lockout_and_ip_spraying", func(t *testing.T) {
		h := newTestHarness(t, config.RegistrationAdminOnly, nil)
		_ = h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
			"client_id":   "mobile-app",
			"name":        "Mobile",
			"client_type": "public",
		}, adminHeaders)

		// Distributed botnet guessing same email from 8 different IPs -> triggers account lockout (AccountMaxAttempts = 8)
		for i := 0; i < 9; i++ {
			ip := fmt.Sprintf("198.51.100.%d:4444", i+1)
			res := h.doPublicFrom(t, "POST", "/v1/auth/login", map[string]any{
				"client_id": "mobile-app",
				"email":     "vip@org.internal",
				"password":  "GuessPassword!123",
			}, nil, ip)
			if i < 8 && res.Code != http.StatusUnauthorized {
				t.Fatalf("distributed attempt %d expected 401, got %d", i+1, res.Code)
			}
			if i == 8 && res.Code != http.StatusTooManyRequests {
				t.Fatalf("distributed attempt 9 expected 429 account lockout, got %d", res.Code)
			}
		}

		// Password spraying from a single IP across 13 distinct emails -> triggers per-IP rate limit (IPMaxAttempts = 12)
		for i := 0; i < 13; i++ {
			res := h.doPublicFrom(t, "POST", "/v1/auth/login", map[string]any{
				"client_id": "mobile-app",
				"email":     fmt.Sprintf("emp%d@org.internal", i),
				"password":  "Spring2026!",
			}, nil, "203.0.113.88:9999")
			if i < 12 && res.Code != http.StatusUnauthorized {
				t.Fatalf("spray attempt %d expected 401, got %d", i+1, res.Code)
			}
			if i == 12 && res.Code != http.StatusTooManyRequests {
				t.Fatalf("spray attempt 13 expected 429 IP rate limit, got %d", res.Code)
			}
		}
	})

	t.Run("invite_registration_flow", func(t *testing.T) {
		h := newTestHarness(t, config.RegistrationInvite, nil)
		invRes := h.doAdmin(t, "POST", "/v1/admin/invites", map[string]any{
			"email": "bob@org.internal",
		}, adminHeaders)
		if invRes.Code != http.StatusCreated {
			t.Fatalf("create invite expected 201, got %d: %s", invRes.Code, invRes.Body.String())
		}
		inviteTok := decodeMap(t, invRes)["invite_token"].(string)

		// Wrong invite fails
		badReg := h.doPublic(t, "POST", "/v1/auth/register", map[string]any{
			"email":        "bob@org.internal",
			"password":     "BobSecurePass!2026",
			"invite_token": "wrong-token",
		}, nil)
		if badReg.Code != http.StatusBadRequest {
			t.Fatalf("invalid invite expected 400, got %d", badReg.Code)
		}

		// Valid invite succeeds
		goodReg := h.doPublic(t, "POST", "/v1/auth/register", map[string]any{
			"email":        "bob@org.internal",
			"password":     "BobSecurePass!2026",
			"invite_token": inviteTok,
		}, nil)
		if goodReg.Code != http.StatusCreated {
			t.Fatalf("valid invite register expected 201, got %d: %s", goodReg.Code, goodReg.Body.String())
		}

		// Reusing invite fails
		reuseReg := h.doPublic(t, "POST", "/v1/auth/register", map[string]any{
			"email":        "bob@org.internal",
			"password":     "BobSecurePass!2026",
			"invite_token": inviteTok,
		}, nil)
		if reuseReg.Code != http.StatusBadRequest {
			t.Fatalf("reused invite expected 400, got %d", reuseReg.Code)
		}
	})

	t.Run("open_registration_anti_enumeration_and_rate_limit", func(t *testing.T) {
		h := newTestHarness(t, config.RegistrationOpen, nil)
		first := h.doPublic(t, "POST", "/v1/auth/register", map[string]any{
			"email":    "open@org.internal",
			"password": "OpenUserPass!2026",
		}, nil)
		if first.Code != http.StatusCreated {
			t.Fatalf("first open register expected 201, got %d", first.Code)
		}
		dup := h.doPublic(t, "POST", "/v1/auth/register", map[string]any{
			"email":    "open@org.internal",
			"password": "OpenUserPass!2026",
		}, nil)
		if dup.Code != http.StatusAccepted {
			t.Fatalf("duplicate open register expected 202 (anti-enumeration), got %d", dup.Code)
		}
	})

	t.Run("internal_db_errors_sanitized_to_500", func(t *testing.T) {
		failingStore := &failingUserStore{Store: memory.NewStore()}
		h := newTestHarness(t, config.RegistrationOpen, failingStore)
		res := h.doPublic(t, "POST", "/v1/auth/register", map[string]any{
			"email":    "err@org.internal",
			"password": "StrongPassword!2026",
		}, nil)
		if res.Code != http.StatusInternalServerError {
			t.Fatalf("internal DB error expected 500, got %d", res.Code)
		}
		body := res.Body.String()
		if bytes.Contains([]byte(body), []byte("pq:")) || bytes.Contains([]byte(body), []byte("secret_table")) {
			t.Fatalf("internal DB error leaked in response: %s", body)
		}
	})
}

type failingUserStore struct {
	*memory.Store
}

func (f *failingUserStore) CreateUser(_ context.Context, _ identity.User, _ string) (identity.User, error) {
	return identity.User{}, errors.New(`pq: relation "secret_table" violates constraint "internal_pk"`)
}

func TestPhase1_PerClientRateLimitAndXFFHardening(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil, "10.0.0.0/8")
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	erpRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "erp-svc",
		"name":                "ERP Service",
		"client_type":         "confidential",
		"auth_method":         "client_secret_basic",
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"erp:read"},
		"rate_limit_per_min":  3,
	}, adminHeaders)
	if erpRes.Code != http.StatusCreated {
		t.Fatalf("create erp-svc expected 201, got %d", erpRes.Code)
	}
	erpSecret := decodeMap(t, erpRes)["client_secret"].(string)

	for i := 0; i < 4; i++ {
		res := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
			"scope": "erp:read",
		}, map[string]string{"Authorization": basicAuthHeader("erp-svc", erpSecret)})
		if i < 3 && res.Code != http.StatusOK {
			t.Fatalf("client req %d expected 200, got %d", i+1, res.Code)
		}
		if i == 3 && res.Code != http.StatusTooManyRequests {
			t.Fatalf("client req 4 expected 429, got %d", res.Code)
		}
	}

	_ = h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":   "spa-web",
		"name":        "SPA",
		"client_type": "public",
	}, adminHeaders)

	for i := 0; i < 6; i++ {
		spoofedIP := fmt.Sprintf("203.0.113.%d", i+1)
		res := h.doPublicFrom(t, "POST", "/v1/auth/login", map[string]any{
			"client_id": "spa-web",
			"email":     "target@org.internal",
			"password":  "WrongPass123",
		}, map[string]string{"X-Forwarded-For": spoofedIP}, "198.51.100.77:5555")
		if i < 5 && res.Code != http.StatusUnauthorized {
			t.Fatalf("spoofed attempt %d expected 401, got %d", i+1, res.Code)
		}
		if i == 5 && res.Code != http.StatusTooManyRequests {
			t.Fatalf("spoofed attempt 6 expected 429 (XFF ignored for untrusted peer), got %d", res.Code)
		}
	}

	badXFF := h.doPublicFrom(t, "GET", "/healthz", nil, map[string]string{
		"X-Forwarded-For": "203.0.113.5, bad-ip, 10.0.0.2",
	}, "10.0.0.2:8443")
	if badXFF.Code != http.StatusBadRequest {
		t.Fatalf("malformed XFF from trusted proxy expected 400, got %d", badXFF.Code)
	}
}

func TestPhase1_ContractValidationAndCrossClientRevoke(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	// 1. Client validation errors must return 400 (never 500)
	badClients := []map[string]any{
		{"client_id": "", "client_type": "public"},
		{"client_id": "bad-type", "client_type": "super"},
		{"client_id": "bad-uri", "client_type": "public", "redirect_uris": []string{"http://evil.example.com/cb"}},
		{"client_id": "bad-grant", "client_type": "public", "allowed_grant_types": []string{"implicit"}},
	}
	for i, body := range badClients {
		res := h.doAdmin(t, "POST", "/v1/admin/clients", body, adminHeaders)
		if res.Code != http.StatusBadRequest {
			t.Fatalf("bad client case %d expected 400, got %d: %s", i, res.Code, res.Body.String())
		}
	}

	// 2. Strict bare email & max password length validation
	badEmail := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":    "Alice <alice@org.internal>",
		"password": "StrongPassword!2026",
	}, adminHeaders)
	if badEmail.Code != http.StatusBadRequest {
		t.Fatalf("display-name email expected 400, got %d", badEmail.Code)
	}

	tooLongPW := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":    "alice@org.internal",
		"password": string(bytes.Repeat([]byte("a"), 300)),
	}, adminHeaders)
	if tooLongPW.Code != http.StatusBadRequest {
		t.Fatalf("oversized password expected 400, got %d", tooLongPW.Code)
	}

	// 3. Cross-client token revocation must be rejected
	c1Res := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":              "app-one",
		"name":                   "App One",
		"client_type":            "confidential",
		"auth_method":            "client_secret_basic",
		"allowed_grant_types":    []string{"password", "refresh_token"},
		"allow_refresh_rotation": false,
	}, adminHeaders)
	c1Secret := decodeMap(t, c1Res)["client_secret"].(string)

	c2Res := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "app-two",
		"name":                "App Two",
		"client_type":         "confidential",
		"auth_method":         "client_secret_basic",
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"svc:read"},
	}, adminHeaders)
	c2Secret := decodeMap(t, c2Res)["client_secret"].(string)

	_ = h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":    "user1@org.internal",
		"password": "StrongPassword!2026",
	}, adminHeaders)

	loginRes := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "user1@org.internal",
		"password": "StrongPassword!2026",
	}, map[string]string{"Authorization": basicAuthHeader("app-one", c1Secret)})
	toks := decodeMap(t, loginRes)["tokens"].(map[string]any)
	app1Access := toks["access_token"].(string)
	app1Refresh := toks["refresh_token"].(string)

	// allow_refresh_rotation=false keeps the same refresh token when refreshed
	refRes := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"refresh_token": app1Refresh,
	}, map[string]string{"Authorization": basicAuthHeader("app-one", c1Secret)})
	if refRes.Code != http.StatusOK {
		t.Fatalf("refresh expected 200, got %d", refRes.Code)
	}
	if decodeMap(t, refRes)["refresh_token"].(string) != app1Refresh {
		t.Fatal("expected same refresh_token when allow_refresh_rotation is false")
	}

	// app-two must NOT be allowed to revoke app-one's access or refresh token
	crossAccRev := h.doPublic(t, "POST", "/v1/token/revoke", map[string]any{
		"token":           app1Access,
		"token_type_hint": "access_token",
	}, map[string]string{"Authorization": basicAuthHeader("app-two", c2Secret)})
	if crossAccRev.Code != http.StatusUnauthorized {
		t.Fatalf("cross-client access revoke expected 401, got %d", crossAccRev.Code)
	}
	crossRefRev := h.doPublic(t, "POST", "/v1/token/revoke", map[string]any{
		"token":           app1Refresh,
		"token_type_hint": "refresh_token",
	}, map[string]string{"Authorization": basicAuthHeader("app-two", c2Secret)})
	if crossRefRev.Code != http.StatusUnauthorized {
		t.Fatalf("cross-client refresh revoke expected 401, got %d", crossRefRev.Code)
	}

	// app-two CAN revoke its own M2M token
	m2mRes := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
		"scope": "svc:read",
	}, map[string]string{"Authorization": basicAuthHeader("app-two", c2Secret)})
	m2mTok := decodeMap(t, m2mRes)["access_token"].(string)
	ownRev := h.doPublic(t, "POST", "/v1/token/revoke", map[string]any{
		"token":           m2mTok,
		"token_type_hint": "access_token",
	}, map[string]string{"Authorization": basicAuthHeader("app-two", c2Secret)})
	if ownRev.Code != http.StatusOK {
		t.Fatalf("own M2M token revoke expected 200, got %d", ownRev.Code)
	}
	intro := h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token": m2mTok,
	}, map[string]string{"Authorization": basicAuthHeader("app-two", c2Secret)})
	if active, _ := decodeMap(t, intro)["active"].(bool); active {
		t.Fatal("revoked M2M token must be inactive")
	}

	// 4. Malformed JSON on optional-body rotate endpoint returns 400
	req := httptest.NewRequest("POST", "/v1/admin/clients/app-one/secrets/rotate", bytes.NewBufferString(`{"revoke_previous": "bad-bool"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Admin-Secret", testAdminSecret)
	req.RemoteAddr = "127.0.0.1:54321"
	rec := httptest.NewRecorder()
	h.adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed optional JSON expected 400, got %d", rec.Code)
	}
}
