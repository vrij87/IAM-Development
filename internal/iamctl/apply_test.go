package iamctl_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/org/identity-service/internal/authentication"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/clients"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/httpapi"
	"github.com/org/identity-service/internal/iamctl"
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

const testAdminSecret = "iamctl-test-admin-secret"

func startTestServers(t *testing.T, issuerURL string) (publicSrv, adminSrv *httptest.Server, store *memory.Store) {
	t.Helper()
	store = memory.NewStore()
	memCache := cache.NewMemoryCache()

	km, err := jwt.NewKeyManager(t.TempDir(), "RS256", time.Hour, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	th, err := cryptography.NewTokenHasher("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("NewTokenHasher: %v", err)
	}
	envCipher, err := cryptography.NewVersionedEnvelopeCipher(1, "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", nil)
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
	proxyResolver, err := middleware.NewTrustedProxyResolver(nil)
	if err != nil {
		t.Fatalf("NewTrustedProxyResolver: %v", err)
	}

	jwtSvc := jwt.NewTokenService(issuerURL, km)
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
		httpapi.ServerOptions{
			RegistrationMode:   config.RegistrationAdminOnly,
			RegRateLimitMax:    5,
			RegRateLimitWindow: time.Hour,
			InviteTTL:          time.Hour,
			AdminMaxAttempts:   100,
			AdminWindow:        time.Minute,
			AdminSecret:        testAdminSecret,
		},
	)
	srv.SetRBACService(rbac.NewService(store, memCache, 10*time.Minute))

	publicSrv = httptest.NewServer(srv.Handler())
	adminSrv = httptest.NewServer(srv.AdminHandler())
	t.Cleanup(publicSrv.Close)
	t.Cleanup(adminSrv.Close)
	return publicSrv, adminSrv, store
}

func TestParseAndValidateManifest(t *testing.T) {
	if _, err := iamctl.ParseManifest([]byte(iamctl.StarterManifestYAML())); err != nil {
		t.Fatalf("StarterManifestYAML must be valid: %v", err)
	}

	badCases := []struct {
		name string
		yaml string
	}{
		{
			name: "empty",
			yaml: "   \n",
		},
		{
			name: "unknown_field",
			yaml: "apiVersion: iam.identity.internal/v1\nkind: AppManifest\nunknown_field: true\n",
		},
		{
			name: "bad_client_type",
			yaml: "client:\n  client_id: app\n  client_type: invalid\n",
		},
		{
			name: "public_with_secret_auth",
			yaml: "client:\n  client_id: spa\n  client_type: public\n  auth_method: client_secret_basic\n",
		},
		{
			name: "role_allow_deny_conflict",
			yaml: "permissions:\n  - name: doc:read\nroles:\n  - name: r1\n    scope: global\n    permissions: [doc:read]\n    denied_permissions: [doc:read]\n",
		},
		{
			name: "app_role_without_client",
			yaml: "roles:\n  - name: r1\n    scope: app\n",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := iamctl.ParseManifest([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for case %s, got nil", tc.name)
			}
		})
	}
}

func TestApply_EndToEnd_IdempotentOnboardingAndConvergence(t *testing.T) {
	publicSrv, adminSrv, store := startTestServers(t, "https://auth.acme.example.com")

	api, err := iamctl.NewHTTPAdminClient(iamctl.ClientConfig{
		AdminURL:    adminSrv.URL,
		PublicURL:   publicSrv.URL,
		AdminSecret: testAdminSecret,
	})
	if err != nil {
		t.Fatalf("NewHTTPAdminClient: %v", err)
	}

	t.Setenv("TEST_ACME_ADMIN_PW", "Super!BootstrapPass99")

	manifestYAML := `
apiVersion: iam.identity.internal/v1
kind: AppManifest
tenant:
  slug: acme
  name: Acme Corp
client:
  client_id: acme-web
  name: Acme Web App
  application_slug: acme-web
  application_name: Acme Web
  client_type: confidential
  auth_method: client_secret_basic
  allowed_grant_types:
    - authorization_code
    - refresh_token
    - client_credentials
  allowed_scopes:
    - openid
    - profile
    - email
  default_scopes:
    - openid
    - profile
  allowed_audiences:
    - https://api.acme.example.com
  redirect_uris:
    - https://app.acme.example.com/callback
  require_mfa: true
  require_dpop: true
  roles:
    - acme:editor
permissions:
  - name: orders:read
    description: Read orders
  - name: orders:write
    description: Write orders
  - name: orders:delete
    description: Delete orders
roles:
  - name: acme:viewer
    description: Viewer
    scope: app
    permissions:
      - orders:read
  - name: acme:editor
    description: Editor
    scope: app
    permissions:
      - orders:read
      - orders:write
    denied_permissions:
      - orders:delete
groups:
  - name: acme-staff
    description: Acme staff
    roles:
      - acme:viewer
admin_user:
  email: admin@acme.example.com
  password_env: TEST_ACME_ADMIN_PW
  display_name: Acme Admin
  roles:
    - org:admin
    - acme:editor
  groups:
    - acme-staff
  attributes:
    department: platform
`

	m, err := iamctl.ParseManifest([]byte(manifestYAML))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}

	// 1. Dry-run should not mutate store
	dryRes, err := iamctl.Apply(context.Background(), api, m, iamctl.ApplyOptions{
		PublicURL: publicSrv.URL,
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("DryRun Apply failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.Env.ClientSecretStatus != "dry-run" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if _, err := store.GetClientByClientID(context.Background(), "acme-web"); err == nil {
		t.Fatalf("dry-run should not have created client acme-web")
	}

	// 2. Initial Apply creates everything cleanly and emits .env snippet
	firstRes, err := iamctl.Apply(context.Background(), api, m, iamctl.ApplyOptions{
		PublicURL: publicSrv.URL,
	})
	if err != nil {
		t.Fatalf("first Apply failed: %v", err)
	}
	if firstRes.Env.Issuer != "https://auth.acme.example.com" {
		t.Fatalf("expected IAM_ISSUER=https://auth.acme.example.com, got %q", firstRes.Env.Issuer)
	}
	if firstRes.Env.JWKSURL != "https://auth.acme.example.com/.well-known/jwks.json" {
		t.Fatalf("unexpected IAM_JWKS_URL: %q", firstRes.Env.JWKSURL)
	}
	if firstRes.Env.ClientID != "acme-web" {
		t.Fatalf("expected IAM_CLIENT_ID=acme-web, got %q", firstRes.Env.ClientID)
	}
	if !strings.HasPrefix(firstRes.Env.ClientSecret, "iam_cs_") || firstRes.Env.ClientSecretStatus != "issued" {
		t.Fatalf("expected issued iam_cs_* secret, got status=%s secret=%q", firstRes.Env.ClientSecretStatus, firstRes.Env.ClientSecret)
	}

	// Verify provisioned client properties on server
	createdClient, err := store.GetClientByClientID(context.Background(), "acme-web")
	if err != nil {
		t.Fatalf("GetClientByClientID: %v", err)
	}
	if !createdClient.RequireMFA || !createdClient.RequireDPoP {
		t.Fatalf("expected require_mfa=true and require_dpop=true, got mfa=%v dpop=%v", createdClient.RequireMFA, createdClient.RequireDPoP)
	}
	if len(createdClient.AllowedAudiences) != 1 || createdClient.AllowedAudiences[0] != "https://api.acme.example.com" {
		t.Fatalf("unexpected allowed_audiences: %v", createdClient.AllowedAudiences)
	}

	// Verify M2M client credentials flow works with emitted client_id + client_secret (without DPoP? wait require_dpop=true!)
	// Verify write .env file preserves real secret on subsequent idempotent run
	envPath := filepath.Join(t.TempDir(), ".env.iam")
	if err := iamctl.WriteEnvFile(envPath, firstRes.Env); err != nil {
		t.Fatalf("WriteEnvFile: %v", err)
	}
	envBytes, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("ReadFile envPath: %v", err)
	}
	for _, want := range []string{
		"IAM_ISSUER=https://auth.acme.example.com",
		"IAM_CLIENT_ID=acme-web",
		"IAM_CLIENT_SECRET=" + firstRes.Env.ClientSecret,
		"IAM_JWKS_URL=https://auth.acme.example.com/.well-known/jwks.json",
	} {
		if !strings.Contains(string(envBytes), want) {
			t.Fatalf(".env missing %q:\n%s", want, string(envBytes))
		}
	}

	// 3. Second Apply with same manifest MUST be completely idempotent (even if bootstrap password env var is unset)
	t.Setenv("TEST_ACME_ADMIN_PW", "")
	secondRes, err := iamctl.Apply(context.Background(), api, m, iamctl.ApplyOptions{
		PublicURL: publicSrv.URL,
	})
	if err != nil {
		t.Fatalf("second idempotent Apply failed: %v", err)
	}
	for _, act := range secondRes.Actions {
		if act.Status != iamctl.StatusUnchanged {
			t.Fatalf("expected unchanged on second apply, got %+v", act)
		}
	}
	if secondRes.Env.ClientSecretStatus != "unchanged" {
		t.Fatalf("expected unchanged secret status, got %q", secondRes.Env.ClientSecretStatus)
	}
	if err := iamctl.WriteEnvFile(envPath, secondRes.Env); err != nil {
		t.Fatalf("second WriteEnvFile failed: %v", err)
	}
	envBytesAfter, _ := os.ReadFile(envPath)
	if !strings.Contains(string(envBytesAfter), "IAM_CLIENT_SECRET="+firstRes.Env.ClientSecret) {
		t.Fatalf("WriteEnvFile clobbered existing secret:\n%s", string(envBytesAfter))
	}

	// 4. Third Apply updates client (clears allowed_audiences, disables require_dpop, updates redirect_uris) and converges role permissions
	updatedYAML := `
apiVersion: iam.identity.internal/v1
kind: AppManifest
tenant:
  slug: acme
  name: Acme Corp
client:
  client_id: acme-web
  name: Acme Web App v2
  client_type: confidential
  auth_method: client_secret_basic
  allowed_audiences: []
  redirect_uris:
    - https://app.acme.example.com/callback
    - https://staging.acme.example.com/callback
  require_mfa: true
  require_dpop: false
permissions:
  - name: orders:read
  - name: orders:write
  - name: orders:delete
roles:
  - name: acme:editor
    description: Editor v2
    scope: app
    permissions:
      - orders:read
      - orders:delete
admin_user:
  email: admin@acme.example.com
  roles:
    - org:admin
    - acme:viewer
`
	mUpdated, err := iamctl.ParseManifest([]byte(updatedYAML))
	if err != nil {
		t.Fatalf("ParseManifest updated: %v", err)
	}
	thirdRes, err := iamctl.Apply(context.Background(), api, mUpdated, iamctl.ApplyOptions{
		PublicURL:    publicSrv.URL,
		RotateSecret: true,
	})
	if err != nil {
		t.Fatalf("third Apply failed: %v", err)
	}
	if thirdRes.Env.ClientSecretStatus != "rotated" || thirdRes.Env.ClientSecret == "" || thirdRes.Env.ClientSecret == firstRes.Env.ClientSecret {
		t.Fatalf("expected new rotated secret, got status=%s secret=%q", thirdRes.Env.ClientSecretStatus, thirdRes.Env.ClientSecret)
	}

	cAfter, _ := store.GetClientByClientID(context.Background(), "acme-web")
	if cAfter.Name != "Acme Web App v2" || cAfter.RequireDPoP || len(cAfter.AllowedAudiences) != 0 || len(cAfter.RedirectURIs) != 2 {
		t.Fatalf("client update did not converge properly: %+v", cAfter)
	}
	roleEditor, err := store.GetRoleByName(context.Background(), "acme:editor")
	if err != nil {
		t.Fatalf("GetRoleByName: %v", err)
	}
	if len(roleEditor.DeniedPermissions) != 0 || len(roleEditor.Permissions) != 2 {
		t.Fatalf("expected acme:editor permissions=[orders:delete, orders:read] denied=[], got allow=%v deny=%v",
			roleEditor.Permissions, roleEditor.DeniedPermissions)
	}

	// Verify rotated secret authenticates on /v1/token/client-credentials while old secret fails
	callCC := func(secret string) int {
		body, _ := json.Marshal(map[string]string{
			"scope": "openid",
		})
		req, _ := http.NewRequest(http.MethodPost, publicSrv.URL+"/v1/token/client-credentials", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth("acme-web", secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("client_credentials request failed: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := callCC(firstRes.Env.ClientSecret); code != http.StatusUnauthorized {
		t.Fatalf("old rotated-out secret expected 401, got %d", code)
	}
	if code := callCC(thirdRes.Env.ClientSecret); code != http.StatusOK {
		t.Fatalf("new rotated secret expected 200, got %d", code)
	}

	// Verify admin_user has expected roles/groups & FormatSummary outputs required env keys
	usersList, err := store.ListUsers(context.Background(), 50, 0)
	if err != nil || len(usersList) != 1 {
		t.Fatalf("expected 1 bootstrapped user, got len=%d err=%v", len(usersList), err)
	}
	authz, err := store.ResolveUserAuthorization(context.Background(), usersList[0].ID, cAfter.ApplicationID)
	if err != nil {
		t.Fatalf("ResolveUserAuthorization: %v", err)
	}
	summaryStr := iamctl.FormatSummary(firstRes)
	for _, key := range []string{"IAM_ISSUER=", "IAM_CLIENT_ID=", "IAM_CLIENT_SECRET=", "IAM_JWKS_URL="} {
		if !strings.Contains(summaryStr, key) {
			t.Fatalf("FormatSummary missing %s:\n%s", key, summaryStr)
		}
	}
	hasOrgAdmin, hasViewer := false, false
	for _, r := range authz.Roles {
		if r == "org:admin" {
			hasOrgAdmin = true
		}
		if r == "acme:viewer" {
			hasViewer = true
		}
	}
	if !hasOrgAdmin || !hasViewer {
		t.Fatalf("expected bootstrapped admin_user to hold org:admin and acme:viewer, got %v", authz.Roles)
	}
}

func TestApply_PublicClientAndAutoGeneratedAdminPassword(t *testing.T) {
	publicSrv, adminSrv, _ := startTestServers(t, "https://id.example.org")
	api, err := iamctl.NewHTTPAdminClient(iamctl.ClientConfig{
		AdminURL:    adminSrv.URL,
		PublicURL:   publicSrv.URL,
		AdminSecret: testAdminSecret,
	})
	if err != nil {
		t.Fatalf("NewHTTPAdminClient: %v", err)
	}

	m, err := iamctl.ParseManifest([]byte(`
apiVersion: iam.identity.internal/v1
kind: AppManifest
client:
  client_id: public-spa
  name: Public SPA
  client_type: public
  auth_method: none
  redirect_uris:
    - https://spa.example.org/callback
admin_user:
  email: spa.admin@example.org
`))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	res, err := iamctl.Apply(context.Background(), api, m, iamctl.ApplyOptions{
		PublicURL: publicSrv.URL,
	})
	if err != nil {
		t.Fatalf("Apply public client failed: %v", err)
	}
	if res.Env.ClientSecretStatus != "public" || res.Env.ClientSecret != "" {
		t.Fatalf("expected public client with empty secret, got status=%q secret=%q", res.Env.ClientSecretStatus, res.Env.ClientSecret)
	}
	if len(res.GeneratedPasswords) != 1 || res.GeneratedPasswords[0].Email != "spa.admin@example.org" || len(res.GeneratedPasswords[0].Password) < 12 {
		t.Fatalf("expected 1 auto-generated bootstrap password, got %+v", res.GeneratedPasswords)
	}
}
