package httpapi_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/pkg/jwt"
)

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func decodeJWTClaimsUnverified(t *testing.T, raw string) jwt.AccessTokenClaims {
	t.Helper()
	parsed, err := josejwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}
	var claims jwt.AccessTokenClaims
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatalf("UnsafeClaimsWithoutVerification: %v", err)
	}
	return claims
}

func TestPhase3_RBACLifecycleWildcardsGroupsAndScopedApps(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret, "X-Admin-Actor": "sec-ops"}

	// Create App A client (billing-web) and App B client (analytics-web)
	billingRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"application_slug":    "app-billing",
		"application_name":    "Billing App",
		"client_id":           "billing-web",
		"name":                "Billing Web",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile", "email"},
	}, adminHeaders)
	if billingRes.Code != http.StatusCreated {
		t.Fatalf("create billing-web expected 201, got %d: %s", billingRes.Code, billingRes.Body.String())
	}
	billingData := decodeMap(t, billingRes)
	billingSecret := billingData["client_secret"].(string)
	billingClient := billingData["client"].(map[string]any)
	billingAppID := billingClient["application_id"].(string)

	analyticsRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"application_slug":    "app-analytics",
		"application_name":    "Analytics App",
		"client_id":           "analytics-web",
		"name":                "Analytics Web",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile"},
	}, adminHeaders)
	if analyticsRes.Code != http.StatusCreated {
		t.Fatalf("create analytics-web expected 201, got %d: %s", analyticsRes.Code, analyticsRes.Body.String())
	}
	analyticsSecret := decodeMap(t, analyticsRes)["client_secret"].(string)

	// Create custom permissions including wildcard permission
	for _, perm := range []string{"billing:*", "billing:invoice:read", "billing:invoice:write", "analytics:report:read"} {
		res := h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{
			"name":        perm,
			"description": "perm " + perm,
		}, adminHeaders)
		if res.Code != http.StatusCreated {
			t.Fatalf("create permission %s expected 201, got %d: %s", perm, res.Code, res.Body.String())
		}
	}

	// Verify system role protection against deletion
	delSys := h.doAdmin(t, "DELETE", "/v1/admin/roles/org:admin", nil, adminHeaders)
	if delSys.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when deleting system role, got %d: %s", delSys.Code, delSys.Body.String())
	}

	// Create wildcard role, attach & detach check, temporary role, and App-A-scoped role
	wildRoleRes := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":        "billing-wild",
		"description": "Wildcard billing role",
		"permissions": []string{"billing:*"},
	}, adminHeaders)
	if wildRoleRes.Code != http.StatusCreated {
		t.Fatalf("create billing-wild expected 201, got %d: %s", wildRoleRes.Code, wildRoleRes.Body.String())
	}

	attachRes := h.doAdmin(t, "POST", "/v1/admin/roles/billing-wild/permissions", map[string]any{
		"permissions": []string{"analytics:report:read"},
	}, adminHeaders)
	if attachRes.Code != http.StatusOK {
		t.Fatalf("attach permission expected 200, got %d: %s", attachRes.Code, attachRes.Body.String())
	}
	detachRes := h.doAdmin(t, "DELETE", "/v1/admin/roles/billing-wild/permissions/analytics:report:read", nil, adminHeaders)
	if detachRes.Code != http.StatusOK {
		t.Fatalf("detach permission expected 200, got %d: %s", detachRes.Code, detachRes.Body.String())
	}

	appRoleRes := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":           "billing-app-editor",
		"application_id": billingAppID,
		"permissions":    []string{"billing:invoice:write"},
	}, adminHeaders)
	if appRoleRes.Code != http.StatusCreated {
		t.Fatalf("create app-scoped role expected 201, got %d: %s", appRoleRes.Code, appRoleRes.Body.String())
	}

	tempRoleRes := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":        "temp-auditor",
		"permissions": []string{"billing:invoice:read"},
	}, adminHeaders)
	if tempRoleRes.Code != http.StatusCreated {
		t.Fatalf("create temp-auditor expected 201, got %d: %s", tempRoleRes.Code, tempRoleRes.Body.String())
	}

	// Provision user Alice
	aliceRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "alice.rbac@example.com",
		"password":     "Str0ngRbacPass!9",
		"display_name": "Alice RBAC",
	}, adminHeaders)
	if aliceRes.Code != http.StatusCreated {
		t.Fatalf("create alice expected 201, got %d: %s", aliceRes.Code, aliceRes.Body.String())
	}
	aliceID := decodeMap(t, aliceRes)["id"].(string)

	// Group inheritance: finance-team -> billing-wild, Alice -> finance-team
	grpRes := h.doAdmin(t, "POST", "/v1/admin/groups", map[string]any{
		"name":        "finance-team",
		"description": "Finance",
	}, adminHeaders)
	if grpRes.Code != http.StatusCreated {
		t.Fatalf("create group expected 201, got %d: %s", grpRes.Code, grpRes.Body.String())
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/groups/finance-team/roles", map[string]any{"role": "billing-wild"}, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("assign group role expected 200, got %d: %s", res.Code, res.Body.String())
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/groups/finance-team/members", map[string]any{"user_id": aliceID}, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("add group member expected 200, got %d: %s", res.Code, res.Body.String())
	}

	// Direct App-scoped role + valid future temporary role
	if res := h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "billing-app-editor"}, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("assign app role expected 200, got %d: %s", res.Code, res.Body.String())
	}
	futureExp := time.Now().UTC().Add(1 * time.Hour)
	if res := h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "temp-auditor", "expires_at": futureExp}, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("assign temp role expected 200, got %d: %s", res.Code, res.Body.String())
	}

	// Login to App A (billing-web) -> receives global, group-inherited, temp, and App A scoped roles
	loginBilling := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "billing-web",
		"client_secret": billingSecret,
		"email":         "alice.rbac@example.com",
		"password":      "Str0ngRbacPass!9",
	}, nil)
	if loginBilling.Code != http.StatusOK {
		t.Fatalf("login billing-web expected 200, got %d: %s", loginBilling.Code, loginBilling.Body.String())
	}
	billingTokens := decodeMap(t, loginBilling)["tokens"].(map[string]any)
	accessA := billingTokens["access_token"].(string)
	refreshA := billingTokens["refresh_token"].(string)

	claimsA := decodeJWTClaimsUnverified(t, accessA)
	for _, expectedRole := range []string{"user", "billing-wild", "billing-app-editor", "temp-auditor"} {
		if !containsStr(claimsA.Roles, expectedRole) {
			t.Fatalf("expected role %q in App A JWT roles=%v", expectedRole, claimsA.Roles)
		}
	}
	if !containsStr(claimsA.Permissions, "billing:*") {
		t.Fatalf("expected billing:* permission in App A JWT perms=%v", claimsA.Permissions)
	}
	if containsStr(claimsA.Permissions, "billing:invoice:write") {
		t.Fatalf("expected JWT claim compression to fold billing:invoice:write under billing:*, got %v", claimsA.Permissions)
	}
	if !containsStr(claimsA.Groups, "finance-team") {
		t.Fatalf("expected finance-team group in App A JWT groups=%v", claimsA.Groups)
	}

	// Login to App B (analytics-web) -> App-A-scoped role must NOT leak into App B JWT
	loginAnalytics := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "analytics-web",
		"client_secret": analyticsSecret,
		"email":         "alice.rbac@example.com",
		"password":      "Str0ngRbacPass!9",
	}, nil)
	if loginAnalytics.Code != http.StatusOK {
		t.Fatalf("login analytics-web expected 200, got %d: %s", loginAnalytics.Code, loginAnalytics.Body.String())
	}
	analyticsTokens := decodeMap(t, loginAnalytics)["tokens"].(map[string]any)
	claimsB := decodeJWTClaimsUnverified(t, analyticsTokens["access_token"].(string))
	if containsStr(claimsB.Roles, "billing-app-editor") {
		t.Fatalf("app-A-scoped role leaked into App B token: roles=%v", claimsB.Roles)
	}
	if !containsStr(claimsB.Roles, "billing-wild") {
		t.Fatalf("global group role missing from App B token: roles=%v", claimsB.Roles)
	}

	// /v1/users/me/authorization reflects App A scoped roles
	meAuthRes := h.doPublic(t, "GET", "/v1/users/me/authorization", nil, map[string]string{
		"Authorization": "Bearer " + accessA,
	})
	if meAuthRes.Code != http.StatusOK {
		t.Fatalf("me/authorization expected 200, got %d: %s", meAuthRes.Code, meAuthRes.Body.String())
	}

	// /v1/authz/check tests wildcard permission + denial + require_mfa step-up
	chkWild := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission": "billing:invoice:delete", // covered by billing:*
	}, map[string]string{"Authorization": "Bearer " + accessA})
	if chkWild.Code != http.StatusOK || decodeMap(t, chkWild)["allowed"] != true {
		t.Fatalf("wildcard billing:* should allow billing:invoice:delete, got %d: %s", chkWild.Code, chkWild.Body.String())
	}

	chkDeny := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission": "analytics:report:read",
	}, map[string]string{"Authorization": "Bearer " + accessA})
	if chkDeny.Code != http.StatusOK || decodeMap(t, chkDeny)["allowed"] != false {
		t.Fatalf("expected allowed=false for analytics:report:read, got %d: %s", chkDeny.Code, chkDeny.Body.String())
	}

	chkMFA := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission":  "billing:invoice:delete",
		"require_mfa": true,
	}, map[string]string{"Authorization": "Bearer " + accessA})
	if chkMFA.Code != http.StatusOK || decodeMap(t, chkMFA)["allowed"] != false || decodeMap(t, chkMFA)["reason"] != "mfa_required" {
		t.Fatalf("expected mfa_required denial without MFA AMR, got %d: %s", chkMFA.Code, chkMFA.Body.String())
	}

	// Remove Alice from finance-team -> Refresh recomputes live RBAC and drops group role & group claim
	if res := h.doAdmin(t, "DELETE", "/v1/admin/groups/finance-team/members/"+aliceID, nil, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("remove group member expected 200, got %d: %s", res.Code, res.Body.String())
	}
	refRes := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id":     "billing-web",
		"client_secret": billingSecret,
		"refresh_token": refreshA,
	}, nil)
	if refRes.Code != http.StatusOK {
		t.Fatalf("refresh expected 200, got %d: %s", refRes.Code, refRes.Body.String())
	}
	refClaims := decodeJWTClaimsUnverified(t, decodeMap(t, refRes)["access_token"].(string))
	if containsStr(refClaims.Roles, "billing-wild") || containsStr(refClaims.Groups, "finance-team") {
		t.Fatalf("removed group role/group still present after refresh: roles=%v groups=%v", refClaims.Roles, refClaims.Groups)
	}

	// Overwrite temp-auditor assignment with past expiration -> excluded from resolved authorization
	pastExp := time.Now().UTC().Add(-5 * time.Minute)
	if res := h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "temp-auditor", "expires_at": pastExp}, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("assign expired temp role expected 200, got %d: %s", res.Code, res.Body.String())
	}
	adminUserAuthz := h.doAdmin(t, "GET", "/v1/admin/users/"+aliceID+"/authorization", nil, adminHeaders)
	if adminUserAuthz.Code != http.StatusOK {
		t.Fatalf("admin get user authz expected 200, got %d: %s", adminUserAuthz.Code, adminUserAuthz.Body.String())
	}
	authzData := decodeMap(t, adminUserAuthz)
	if rawRoles, ok := authzData["roles"].([]any); ok {
		for _, r := range rawRoles {
			if r.(string) == "temp-auditor" {
				t.Fatalf("expired role temp-auditor must be excluded from authorization, got %v", rawRoles)
			}
		}
	}
}

func TestPhase3_ClientM2MRolesAndRevocation(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	adminHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "worker-svc",
		"name":                "Worker Service",
		"client_type":         "confidential",
		"auth_method":         "client_secret_basic",
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"events:write"},
	}, adminHeaders)
	if cRes.Code != http.StatusCreated {
		t.Fatalf("create worker-svc expected 201, got %d: %s", cRes.Code, cRes.Body.String())
	}
	cData := decodeMap(t, cRes)
	clientUUID := cData["client"].(map[string]any)["id"].(string)
	clientSecret := cData["client_secret"].(string)

	h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "events:publish"}, adminHeaders)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":        "worker-publisher",
		"permissions": []string{"events:publish"},
	}, adminHeaders)

	if res := h.doAdmin(t, "POST", "/v1/admin/clients/"+clientUUID+"/roles", map[string]any{"role": "worker-publisher"}, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("assign client role expected 200, got %d: %s", res.Code, res.Body.String())
	}

	m2mRes := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
		"scope": "events:write",
	}, map[string]string{"Authorization": basicAuthHeader("worker-svc", clientSecret)})
	if m2mRes.Code != http.StatusOK {
		t.Fatalf("m2m token expected 200, got %d: %s", m2mRes.Code, m2mRes.Body.String())
	}
	m2mAccess := decodeMap(t, m2mRes)["access_token"].(string)

	introRes := h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token": m2mAccess,
	}, map[string]string{"Authorization": basicAuthHeader("worker-svc", clientSecret)})
	if introRes.Code != http.StatusOK {
		t.Fatalf("introspect expected 200, got %d", introRes.Code)
	}
	intro := decodeMap(t, introRes)
	if intro["active"] != true || intro["token_use"] != "m2m" {
		t.Fatalf("expected active m2m token, got %v", intro)
	}

	claims := decodeJWTClaimsUnverified(t, m2mAccess)
	if !containsStr(claims.Roles, "service") || !containsStr(claims.Roles, "worker-publisher") || !containsStr(claims.Permissions, "events:publish") {
		t.Fatalf("expected client RBAC claims in M2M JWT, got roles=%v perms=%v", claims.Roles, claims.Permissions)
	}

	// Revoke client role and verify /v1/authz/check denies immediately and new M2M token omits role
	if res := h.doAdmin(t, "DELETE", "/v1/admin/clients/"+clientUUID+"/roles/worker-publisher", nil, adminHeaders); res.Code != http.StatusOK {
		t.Fatalf("revoke client role expected 200, got %d: %s", res.Code, res.Body.String())
	}

	chkAfterRevoke := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission": "events:publish",
	}, map[string]string{"Authorization": "Bearer " + m2mAccess})
	if chkAfterRevoke.Code != http.StatusOK || decodeMap(t, chkAfterRevoke)["allowed"] != false {
		t.Fatalf("expected live /v1/authz/check denial after client role revoke, got %d: %s", chkAfterRevoke.Code, chkAfterRevoke.Body.String())
	}

	m2mRes2 := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
		"scope": "events:write",
	}, map[string]string{"Authorization": basicAuthHeader("worker-svc", clientSecret)})
	claims2 := decodeJWTClaimsUnverified(t, decodeMap(t, m2mRes2)["access_token"].(string))
	if containsStr(claims2.Roles, "worker-publisher") || containsStr(claims2.Permissions, "events:publish") {
		t.Fatalf("revoked role leaked into new M2M token: roles=%v perms=%v", claims2.Roles, claims2.Permissions)
	}
}

func TestPhase3_RBACAdminJWTAuthAndAuditLogs(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrapHeaders := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "admin-portal",
		"name":                "Admin Portal",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password"},
		"allowed_scopes":      []string{"openid", "profile"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrapHeaders)
	portalSecret := decodeMap(t, cRes)["client_secret"].(string)

	// Create 3 users: alice (org:admin), bob (user-manager: iam:users:read + iam:users:write), charlie (plain user)
	createUser := func(email string) string {
		res := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
			"email":        email,
			"password":     "AdminJwtPass!12",
			"display_name": email,
		}, bootstrapHeaders)
		if res.Code != http.StatusCreated {
			t.Fatalf("create user %s expected 201, got %d: %s", email, res.Code, res.Body.String())
		}
		return decodeMap(t, res)["id"].(string)
	}
	aliceID := createUser("alice.orgadmin@example.com")
	bobID := createUser("bob.usrmgr@example.com")
	_ = createUser("charlie.plain@example.com")

	if res := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":        "user-manager",
		"permissions": []string{"iam:users:read", "iam:users:write"},
	}, bootstrapHeaders); res.Code != http.StatusCreated {
		t.Fatalf("create user-manager role expected 201, got %d: %s", res.Code, res.Body.String())
	}
	h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "org:admin"}, bootstrapHeaders)
	h.doAdmin(t, "POST", "/v1/admin/users/"+bobID+"/roles", map[string]any{"role": "user-manager"}, bootstrapHeaders)

	loginUser := func(email string) string {
		res := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
			"client_id":     "admin-portal",
			"client_secret": portalSecret,
			"email":         email,
			"password":      "AdminJwtPass!12",
		}, nil)
		if res.Code != http.StatusOK {
			t.Fatalf("login %s expected 200, got %d: %s", email, res.Code, res.Body.String())
		}
		return decodeMap(t, res)["tokens"].(map[string]any)["access_token"].(string)
	}
	aliceJWT := loginUser("alice.orgadmin@example.com")
	bobJWT := loginUser("bob.usrmgr@example.com")
	charlieJWT := loginUser("charlie.plain@example.com")

	// Plain user Charlie cannot access admin routes
	if res := h.doAdmin(t, "GET", "/v1/admin/users", nil, map[string]string{"Authorization": "Bearer " + charlieJWT}); res.Code != http.StatusForbidden {
		t.Fatalf("plain user must get 403 on admin endpoint, got %d", res.Code)
	}

	// Bob (user-manager) can manage users WITHOUT X-Admin-Secret, even if attempting to spoof X-Admin-Actor
	bobHeaders := map[string]string{
		"Authorization": "Bearer " + bobJWT,
		"X-Admin-Actor": "spoofed-ceo",
	}
	if res := h.doAdmin(t, "GET", "/v1/admin/users", nil, bobHeaders); res.Code != http.StatusOK {
		t.Fatalf("bob with iam:users:read expected 200, got %d: %s", res.Code, res.Body.String())
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "dave.managed@example.com",
		"password":     "ManagedPass!123",
		"display_name": "Dave",
	}, bobHeaders); res.Code != http.StatusCreated {
		t.Fatalf("bob with iam:users:write expected 201, got %d: %s", res.Code, res.Body.String())
	}
	// Bob lacks iam:roles:write -> 403
	if res := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "rogue-role"}, bobHeaders); res.Code != http.StatusForbidden {
		t.Fatalf("bob without iam:roles:write expected 403, got %d", res.Code)
	}

	// Alice (org:admin JWT) can query audit logs and verify anti-spoofed actor attribution ("user:" + bobID)
	auditRes := h.doAdmin(t, "GET", "/v1/admin/audit-logs?action=user.created&actor=user:"+bobID, nil, map[string]string{
		"Authorization": "Bearer " + aliceJWT,
	})
	if auditRes.Code != http.StatusOK {
		t.Fatalf("alice org:admin GET /v1/admin/audit-logs expected 200, got %d: %s", auditRes.Code, auditRes.Body.String())
	}
	logs := decodeMap(t, auditRes)["audit_logs"].([]any)
	if len(logs) != 1 {
		t.Fatalf("expected 1 audit log attributed to verified JWT actor user:%s, got %d: %s", bobID, len(logs), auditRes.Body.String())
	}

	// Alice revokes Bob's user-manager role -> Bob's still-unexpired JWT is rejected in 0ms on next admin request
	if res := h.doAdmin(t, "DELETE", "/v1/admin/users/"+bobID+"/roles/user-manager", nil, map[string]string{
		"Authorization": "Bearer " + aliceJWT,
	}); res.Code != http.StatusOK {
		t.Fatalf("alice revoke bob role expected 200, got %d: %s", res.Code, res.Body.String())
	}
	if res := h.doAdmin(t, "GET", "/v1/admin/users", nil, map[string]string{
		"Authorization": "Bearer " + bobJWT,
	}); res.Code != http.StatusForbidden {
		t.Fatalf("expected immediate 403 cutoff for bob's JWT after role revocation, got %d", res.Code)
	}
}

func TestPhase3_HardeningEscalationDenyCascadeBatchAndAuditChain(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"application_slug":    "corp-app",
		"application_name":    "Corp App",
		"client_id":           "corp-portal",
		"name":                "Corp Portal",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "client_credentials"},
		"allowed_scopes":      []string{"openid", "profile", "reports:read"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	if cRes.Code != http.StatusCreated {
		t.Fatalf("create corp-portal expected 201, got %d: %s", cRes.Code, cRes.Body.String())
	}
	cData := decodeMap(t, cRes)
	clientSecret := cData["client_secret"].(string)
	clientUUID := cData["client"].(map[string]any)["id"].(string)

	// 1. Create custom permissions & verify system role protection
	for _, perm := range []string{"reports:*", "reports:read", "reports:export", "payroll:write"} {
		if res := h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": perm}, bootstrap); res.Code != http.StatusCreated {
			t.Fatalf("create perm %s expected 201, got %d", perm, res.Code)
		}
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/roles/org:admin/permissions", map[string]any{"permissions": []string{"reports:read"}}, bootstrap); res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 mutating system role permissions, got %d: %s", res.Code, res.Body.String())
	}
	if res := h.doAdmin(t, "DELETE", "/v1/admin/roles/org:admin/permissions/iam:admin", nil, bootstrap); res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 detaching from system role, got %d: %s", res.Code, res.Body.String())
	}

	// Non-existent application_id must fail validation with 404
	if res := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":           "bad-app-role",
		"application_id": "00000000-0000-0000-0000-000000000000",
	}, bootstrap); res.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown application_id, got %d: %s", res.Code, res.Body.String())
	}

	// Provision delegated admin (iam:roles:read + iam:roles:write + reports:read) and normal target user
	createUser := func(email string) string {
		res := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
			"email":        email,
			"password":     "Hard3nedPass!9",
			"display_name": email,
		}, bootstrap)
		if res.Code != http.StatusCreated {
			t.Fatalf("create user %s failed %d: %s", email, res.Code, res.Body.String())
		}
		return decodeMap(t, res)["id"].(string)
	}
	roleAdminID := createUser("rolemgr@example.com")
	aliceID := createUser("alice.hard@example.com")

	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":        "delegated-role-admin",
		"permissions": []string{"iam:roles:read", "iam:roles:write", "reports:read"},
	}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+roleAdminID+"/roles", map[string]any{"role": "delegated-role-admin"}, bootstrap)

	login := func(email string) string {
		res := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
			"client_id":     "corp-portal",
			"client_secret": clientSecret,
			"email":         email,
			"password":      "Hard3nedPass!9",
		}, nil)
		if res.Code != http.StatusOK {
			t.Fatalf("login %s failed %d: %s", email, res.Code, res.Body.String())
		}
		return decodeMap(t, res)["tokens"].(map[string]any)["access_token"].(string)
	}
	roleAdminJWT := login("rolemgr@example.com")
	roleAdminHdr := map[string]string{"Authorization": "Bearer " + roleAdminJWT}

	// Privilege escalation checks: delegated-role-admin cannot grant org:admin, attach iam:admin, or attach unheld payroll:write
	if res := h.doAdmin(t, "POST", "/v1/admin/users/"+roleAdminID+"/roles", map[string]any{"role": "org:admin"}, roleAdminHdr); res.Code != http.StatusForbidden {
		t.Fatalf("delegated admin assigning org:admin expected 403, got %d: %s", res.Code, res.Body.String())
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "escalated", "permissions": []string{"iam:admin"}}, roleAdminHdr); res.Code != http.StatusForbidden {
		t.Fatalf("delegated admin attaching iam:admin expected 403, got %d: %s", res.Code, res.Body.String())
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "payroll-esc", "permissions": []string{"payroll:write"}}, roleAdminHdr); res.Code != http.StatusForbidden {
		t.Fatalf("delegated admin attaching unheld payroll:write expected 403, got %d: %s", res.Code, res.Body.String())
	}
	// Delegated admin CAN create a role using permissions it already holds (reports:read)
	if res := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "report-viewer", "permissions": []string{"reports:read"}}, roleAdminHdr); res.Code != http.StatusCreated {
		t.Fatalf("delegated admin creating held-perm role expected 201, got %d: %s", res.Code, res.Body.String())
	}

	// 2 & 3. Explicit deny overrides wildcard allow + Scope intersection + Batch Policy Evaluation (#3, #6)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":        "reports-wildcard",
		"permissions": []string{"reports:*"},
	}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name": "export-restricted",
		"grants": []map[string]any{
			{"permission": "reports:export", "effect": "deny"},
		},
	}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "reports-wildcard"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "export-restricted"}, bootstrap)

	aliceJWT := login("alice.hard@example.com")
	aliceAuth := map[string]string{"Authorization": "Bearer " + aliceJWT}

	// Single check with enforce_scope: Alice holds reports:* in RBAC, but token only has scope "openid profile reports:read" -> reports:write must be denied by scope intersection!
	chkScope := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission":    "reports:write",
		"enforce_scope": true,
	}, aliceAuth)
	if chkScope.Code != http.StatusOK || decodeMap(t, chkScope)["allowed"] != false || decodeMap(t, chkScope)["reason"] != "insufficient_token_scope" {
		t.Fatalf("expected insufficient_token_scope when scope lacks permission, got %d: %s", chkScope.Code, chkScope.Body.String())
	}

	// Batch check verifying deny-overrides-wildcard-allow, wildcard allow, and MFA requirement in 1 request
	batchRes := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"checks": []map[string]any{
			{"permission": "reports:read"},
			{"permission": "reports:export"},
			{"permission": "reports:read", "require_mfa": true},
		},
	}, aliceAuth)
	if batchRes.Code != http.StatusOK {
		t.Fatalf("batch authz check expected 200, got %d: %s", batchRes.Code, batchRes.Body.String())
	}
	results := decodeMap(t, batchRes)["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("expected 3 batch results, got %d", len(results))
	}
	r0 := results[0].(map[string]any)
	r1 := results[1].(map[string]any)
	r2 := results[2].(map[string]any)
	if r0["allowed"] != true {
		t.Fatalf("expected reports:read allowed via reports:*, got %v", r0)
	}
	if r1["allowed"] != false || r1["reason"] != "explicitly_denied" {
		t.Fatalf("expected explicit deny to override reports:*, got %v", r1)
	}
	if r2["allowed"] != false || r2["reason"] != "mfa_required" {
		t.Fatalf("expected mfa_required on r2, got %v", r2)
	}

	// 2 & 7. Group role cascade revocation + live introspection + Group/Role/Client CRUD (#2, #7)
	h.doAdmin(t, "POST", "/v1/admin/groups", map[string]any{"name": "ops-team", "description": "Ops"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "ops-runner", "permissions": []string{"payroll:write"}}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/groups/ops-team/roles", map[string]any{"role": "ops-runner"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/groups/ops-team/members", map[string]any{"user_id": aliceID}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/clients/"+clientUUID+"/roles", map[string]any{"role": "report-viewer"}, bootstrap)

	// Client authorization inspection endpoint
	cliAuthRes := h.doAdmin(t, "GET", "/v1/admin/clients/"+clientUUID+"/authorization", nil, bootstrap)
	if cliAuthRes.Code != http.StatusOK || !containsStrAny(decodeMap(t, cliAuthRes)["roles"].([]any), "report-viewer") {
		t.Fatalf("expected client authorization summary with report-viewer, got %d: %s", cliAuthRes.Code, cliAuthRes.Body.String())
	}

	// Single role GET & PATCH, Single group GET (with members list) & PATCH
	if res := h.doAdmin(t, "GET", "/v1/admin/roles/ops-runner", nil, bootstrap); res.Code != http.StatusOK {
		t.Fatalf("GET single role expected 200, got %d", res.Code)
	}
	if res := h.doAdmin(t, "PATCH", "/v1/admin/roles/ops-runner", map[string]any{"description": "Ops Runner Updated"}, bootstrap); res.Code != http.StatusOK {
		t.Fatalf("PATCH role expected 200, got %d", res.Code)
	}
	grpGet := h.doAdmin(t, "GET", "/v1/admin/groups/ops-team", nil, bootstrap)
	if grpGet.Code != http.StatusOK || !containsStrAny(decodeMap(t, grpGet)["members"].([]any), aliceID) {
		t.Fatalf("GET group expected 200 with member %s, got %d: %s", aliceID, grpGet.Code, grpGet.Body.String())
	}
	if res := h.doAdmin(t, "PATCH", "/v1/admin/groups/ops-team", map[string]any{"name": "ops-team", "description": "Updated Ops"}, bootstrap); res.Code != http.StatusOK {
		t.Fatalf("PATCH group expected 200, got %d", res.Code)
	}

	// Mint token BEFORE revoking role from group, then revoke role from group -> live /v1/token/introspect reflects removal in 0ms
	aliceJWTWithOps := login("alice.hard@example.com")
	if res := h.doAdmin(t, "DELETE", "/v1/admin/groups/ops-team/roles/ops-runner", nil, bootstrap); res.Code != http.StatusOK {
		t.Fatalf("revoke group role expected 200, got %d: %s", res.Code, res.Body.String())
	}
	introRes := h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token":         aliceJWTWithOps,
		"client_id":     "corp-portal",
		"client_secret": clientSecret,
	}, nil)
	if introRes.Code != http.StatusOK {
		t.Fatalf("introspect expected 200, got %d: %s", introRes.Code, introRes.Body.String())
	}
	if rawPerms, ok := decodeMap(t, introRes)["permissions"].([]any); ok && containsStrAny(rawPerms, "payroll:write") {
		t.Fatalf("expected live introspect to remove payroll:write after group role revocation, got %v", rawPerms)
	}

	// Delete group + delete custom permission
	if res := h.doAdmin(t, "DELETE", "/v1/admin/groups/ops-team", nil, bootstrap); res.Code != http.StatusOK {
		t.Fatalf("DELETE group expected 200, got %d", res.Code)
	}
	if res := h.doAdmin(t, "DELETE", "/v1/admin/permissions/payroll:write", nil, bootstrap); res.Code != http.StatusOK {
		t.Fatalf("DELETE custom permission expected 200, got %d: %s", res.Code, res.Body.String())
	}

	// 5. Audit log recording of escalation denials + rich filters + cryptographic SHA-256 chain verification
	escLogs := h.doAdmin(t, "GET", "/v1/admin/audit-logs?action=rbac.escalation_blocked&target_type=rbac", nil, bootstrap)
	if escLogs.Code != http.StatusOK || len(decodeMap(t, escLogs)["audit_logs"].([]any)) < 3 {
		t.Fatalf("expected >=3 rbac.escalation_blocked audit entries, got %d: %s", escLogs.Code, escLogs.Body.String())
	}
	verifyRes := h.doAdmin(t, "GET", "/v1/admin/audit-logs/verify", nil, bootstrap)
	if verifyRes.Code != http.StatusOK || decodeMap(t, verifyRes)["valid"] != true {
		t.Fatalf("expected valid SHA-256 audit log chain, got %d: %s", verifyRes.Code, verifyRes.Body.String())
	}
}

func containsStrAny(items []any, target string) bool {
	for _, it := range items {
		if s, ok := it.(string); ok && s == target {
			return true
		}
	}
	return false
}
