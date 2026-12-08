package httpapi_test

import (
	"bytes"
	"encoding/json"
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
	"github.com/org/identity-service/internal/rbac"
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
)

func buildAPIServerPair(t *testing.T, sharedStore identity.Store, sharedCache *cache.MemoryCache, km jwt.KeyProvider) (*httpapi.Server, *httpapi.Server) {
	t.Helper()
	th, _ := cryptography.NewTokenHasher("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	envCipher, _ := cryptography.NewVersionedEnvelopeCipher(1, testMFAKEKHex, nil)
	ph := cryptography.NewPasswordHasher(cryptography.Argon2Params{
		MemoryKiB: 16 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32, MaxConcurrency: 8,
	})
	proxyResolver, _ := middleware.NewTrustedProxyResolver(nil)

	makeNode := func() *httpapi.Server {
		jwtSvc := jwt.NewTokenService("https://identity.internal", km)
		clientSvc := clients.NewService(sharedStore, sharedCache, sharedCache, th)
		clientSvc.SetRevocationCache(sharedCache)
		userSvc := users.NewService(sharedStore, ph, th, sharedCache, 10*time.Minute)
		sessionSvc := sessions.NewService(sharedStore, sharedCache, 24*time.Hour, 10*time.Minute)
		tokenSvc := tokens.NewService(sharedStore, sharedCache, jwtSvc, th, 10*time.Minute, 24*time.Hour)
		mfaSvc := mfa.NewService(sharedStore, sharedCache, envCipher, th, "MultiNode", 8, 24*time.Hour, 10*time.Minute, 30*time.Second, 5*time.Minute)
		recSvc := recovery.NewService(sharedStore, ph, th, sharedCache, sharedCache, 15*time.Minute, 24*time.Hour, 24*time.Hour, 10*time.Minute)
		authSvc, err := authentication.NewService(
			sharedStore, clientSvc, sessionSvc, tokenSvc, mfaSvc, social.NewRegistry(nil), ph, th, envCipher,
			sharedCache, sharedCache, sharedCache,
			authentication.RateLimitPolicy{PairMaxAttempts: 10, AccountMaxAttempts: 10, IPMaxAttempts: 20, Window: 15 * time.Minute, LockoutDuration: 5 * time.Minute},
			authentication.Phase2Policy{MFAChallengeTTL: 5 * time.Minute, MFAChallengeMaxAttempts: 5, SocialStateTTL: 10 * time.Minute},
		)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		srv := httpapi.NewServer(observability.NewLogger(), sharedStore, sharedCache, authSvc, userSvc, clientSvc, sessionSvc, tokenSvc, mfaSvc, recSvc, km, proxyResolver, httpapi.ServerOptions{
			RegistrationMode: config.RegistrationAdminOnly, AdminMaxAttempts: 100, AdminWindow: time.Minute, AdminSecret: testAdminSecret,
		})
		srv.SetRBACService(rbac.NewService(sharedStore, sharedCache, 10*time.Minute))
		return srv
	}
	return makeNode(), makeNode()
}

func httpJSON(t *testing.T, client *http.Client, method, urlStr string, body any, headers map[string]string) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, urlStr, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s error: %v", method, urlStr, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestPriority2_MultiInstanceSharedRevocationAndRBACSync(t *testing.T) {
	sharedStore := memory.NewStore()
	sharedCache := cache.NewMemoryCache()
	km, err := jwt.NewKeyManager(t.TempDir(), "RS256", time.Hour, testKEKHex)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	nodeA, nodeB := buildAPIServerPair(t, sharedStore, sharedCache, km)
	pubA := httptest.NewServer(nodeA.Handler())
	admA := httptest.NewServer(nodeA.AdminHandler())
	pubB := httptest.NewServer(nodeB.Handler())
	admB := httptest.NewServer(nodeB.AdminHandler())
	defer pubA.Close()
	defer admA.Close()
	defer pubB.Close()
	defer admB.Close()

	httpCli := pubA.Client()
	admHdr := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Provision client + admin user on Node A
	_, cData := httpJSON(t, httpCli, "POST", admA.URL+"/v1/admin/clients", map[string]any{
		"client_id": "multi-node-web", "name": "MultiNode", "client_type": "confidential",
		"auth_method": "client_secret_post", "allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes": []string{"openid", "profile"}, "allowed_audiences": []string{"iam-admin"},
	}, admHdr)
	cSecret := cData["client_secret"].(string)

	_, uData := httpJSON(t, httpCli, "POST", admA.URL+"/v1/admin/users", map[string]any{
		"email": "cluster@example.com", "password": "Cluster!Pass9",
	}, admHdr)
	uid := uData["id"].(string)
	httpJSON(t, httpCli, "POST", admA.URL+"/v1/admin/users/"+uid+"/roles", map[string]any{"role": "org:admin"}, admHdr)

	// Login on Node A -> verify admin access works on Node B
	_, loginData := httpJSON(t, httpCli, "POST", pubA.URL+"/v1/auth/login", map[string]any{
		"client_id": "multi-node-web", "client_secret": cSecret,
		"email": "cluster@example.com", "password": "Cluster!Pass9",
	}, nil)
	tokMap := loginData["tokens"].(map[string]any)
	accA := tokMap["access_token"].(string)
	refA := tokMap["refresh_token"].(string)

	respB, _ := httpJSON(t, httpCli, "GET", admB.URL+"/v1/admin/users", nil, map[string]string{"Authorization": "Bearer " + accA})
	if respB.StatusCode != http.StatusOK {
		t.Fatalf("token minted on Node A expected 200 on Node B, got %d", respB.StatusCode)
	}

	// Revoke org:admin on Node A -> Node B rejects in 0ms
	httpJSON(t, httpCli, "DELETE", admA.URL+"/v1/admin/users/"+uid+"/roles/org:admin", nil, admHdr)
	respBAfter, _ := httpJSON(t, httpCli, "GET", admB.URL+"/v1/admin/users", nil, map[string]string{"Authorization": "Bearer " + accA})
	if respBAfter.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked admin role on Node A expected 403 on Node B, got %d", respBAfter.StatusCode)
	}

	// Rotate refresh on Node B, then replay old refA on Node A -> cross-node reuse detection revokes family!
	rRefB, refBData := httpJSON(t, httpCli, "POST", pubB.URL+"/v1/auth/refresh", map[string]any{
		"client_id": "multi-node-web", "client_secret": cSecret, "refresh_token": refA,
	}, nil)
	if rRefB.StatusCode != http.StatusOK {
		t.Fatalf("refresh on Node B expected 200, got %d", rRefB.StatusCode)
	}
	refB := refBData["refresh_token"].(string)

	rReplayA, _ := httpJSON(t, httpCli, "POST", pubA.URL+"/v1/auth/refresh", map[string]any{
		"client_id": "multi-node-web", "client_secret": cSecret, "refresh_token": refA,
	}, nil)
	if rReplayA.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-node refresh replay expected 401, got %d", rReplayA.StatusCode)
	}
	rDeadB, _ := httpJSON(t, httpCli, "POST", pubB.URL+"/v1/auth/refresh", map[string]any{
		"client_id": "multi-node-web", "client_secret": cSecret, "refresh_token": refB,
	}, nil)
	if rDeadB.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected token family revoked on Node B after replay on Node A, got %d", rDeadB.StatusCode)
	}
}
