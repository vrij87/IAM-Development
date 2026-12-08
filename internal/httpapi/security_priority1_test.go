package httpapi_test

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/httpapi"
	"github.com/org/identity-service/internal/store/memory"
)

func TestPriority1_PrivilegeEscalationAndDenyOverrides(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "sec-app",
		"name":                "Sec App",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "client_credentials"},
		"allowed_scopes":      []string{"openid", "profile", "billing:read"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	cData := decodeMap(t, cRes)
	clientUUID := cData["client"].(map[string]any)["id"].(string)
	clientSecret := cData["client_secret"].(string)

	for _, perm := range []string{"billing:*", "billing:read", "billing:refund"} {
		h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": perm}, bootstrap)
	}
	createUser := func(email string) string {
		res := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
			"email": email, "password": "SecTest!Password9",
		}, bootstrap)
		return decodeMap(t, res)["id"].(string)
	}
	delegatedID := createUser("delegated@example.com")
	victimID := createUser("victim@example.com")
	superDeniedID := createUser("superdenied@example.com")

	// Delegated admin gets iam:roles:read + iam:roles:write + billing:read only
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":        "team-role-mgr",
		"permissions": []string{"iam:roles:read", "iam:roles:write", "billing:read"},
	}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+delegatedID+"/roles", map[string]any{"role": "team-role-mgr"}, bootstrap)

	// Group already holding org:admin
	h.doAdmin(t, "POST", "/v1/admin/groups", map[string]any{"name": "super-group"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/groups/super-group/roles", map[string]any{"role": "org:admin"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/groups", map[string]any{"name": "plain-group"}, bootstrap)

	login := func(email string) string {
		res := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
			"client_id": "sec-app", "client_secret": clientSecret,
			"email": email, "password": "SecTest!Password9",
		}, nil)
		return decodeMap(t, res)["tokens"].(map[string]any)["access_token"].(string)
	}
	delHdr := map[string]string{"Authorization": "Bearer " + login("delegated@example.com")}

	// 1. Escalation via Group role assignment, Group membership, Client role, and Key permission blocked (403)
	if res := h.doAdmin(t, "POST", "/v1/admin/groups/plain-group/roles", map[string]any{"role": "org:admin"}, delHdr); res.Code != http.StatusForbidden {
		t.Fatalf("assigning org:admin to group expected 403, got %d", res.Code)
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/groups/super-group/members", map[string]any{"user_id": delegatedID}, delHdr); res.Code != http.StatusForbidden {
		t.Fatalf("adding self to super-group expected 403, got %d", res.Code)
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/clients/"+clientUUID+"/roles", map[string]any{"role": "org:admin"}, delHdr); res.Code != http.StatusForbidden {
		t.Fatalf("assigning org:admin to client expected 403, got %d", res.Code)
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "key-esc", "permissions": []string{"iam:keys:write"}}, delHdr); res.Code != http.StatusForbidden {
		t.Fatalf("attaching iam:keys:write expected 403, got %d", res.Code)
	}

	// 2. Deny-overrides-allow across Group deny, M2M client deny, and org:admin superuser deny
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "billing-all", "permissions": []string{"billing:*"}}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":   "refund-blocker",
		"grants": []map[string]any{{"permission": "billing:refund", "effect": "deny"}},
	}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+victimID+"/roles", map[string]any{"role": "billing-all"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/groups/plain-group/roles", map[string]any{"role": "refund-blocker"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/groups/plain-group/members", map[string]any{"user_id": victimID}, bootstrap)

	victimJWT := login("victim@example.com")
	chkVictim := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"checks": []map[string]any{
			{"permission": "billing:read"},
			{"permission": "billing:refund"},
		},
	}, map[string]string{"Authorization": "Bearer " + victimJWT})
	resSlice := decodeMap(t, chkVictim)["results"].([]any)
	if resSlice[0].(map[string]any)["allowed"] != true {
		t.Fatalf("expected billing:read allowed, got %v", resSlice[0])
	}
	if resSlice[1].(map[string]any)["allowed"] != false || resSlice[1].(map[string]any)["reason"] != "explicitly_denied" {
		t.Fatalf("group deny must override direct billing:*, got %v", resSlice[1])
	}

	// Deny even beats org:admin on superuser admin endpoint (/v1/admin/keys/rotate)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"name":   "deny-key-rot",
		"grants": []map[string]any{{"permission": "iam:keys:write", "effect": "deny"}},
	}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+superDeniedID+"/roles", map[string]any{"role": "org:admin"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+superDeniedID+"/roles", map[string]any{"role": "deny-key-rot"}, bootstrap)
	superDeniedJWT := login("superdenied@example.com")
	if res := h.doAdmin(t, "POST", "/v1/admin/keys/rotate", nil, map[string]string{"Authorization": "Bearer " + superDeniedJWT}); res.Code != http.StatusForbidden {
		t.Fatalf("explicit deny on iam:keys:write must block even org:admin, got %d", res.Code)
	}

	// M2M client deny overrides wildcard
	h.doAdmin(t, "POST", "/v1/admin/clients/"+clientUUID+"/roles", map[string]any{"role": "billing-all"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/clients/"+clientUUID+"/roles", map[string]any{"role": "refund-blocker"}, bootstrap)
	m2mRes := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
		"client_id": "sec-app", "client_secret": clientSecret, "scope": "billing:read",
	}, nil)
	m2mJWT := decodeMap(t, m2mRes)["access_token"].(string)
	m2mChk := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{"permission": "billing:refund"}, map[string]string{"Authorization": "Bearer " + m2mJWT})
	if decodeMap(t, m2mChk)["allowed"] != false || decodeMap(t, m2mChk)["reason"] != "explicitly_denied" {
		t.Fatalf("client M2M explicit deny must block billing:refund, got %s", m2mChk.Body.String())
	}
}

func TestPriority1_JWTReplayStaleTokensAndConcurrentRevocation(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "conc-app",
		"name":                "Conc App",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile"},
	}, bootstrap)
	cSecret := decodeMap(t, cRes)["client_secret"].(string)

	uRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email": "replay@example.com", "password": "Replay!Pass123",
	}, bootstrap)
	userID := decodeMap(t, uRes)["id"].(string)

	h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "app:use"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "app-member", "permissions": []string{"app:use"}}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/users/"+userID+"/roles", map[string]any{"role": "app-member"}, bootstrap)

	login := func() (string, string) {
		res := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
			"client_id": "conc-app", "client_secret": cSecret,
			"email": "replay@example.com", "password": "Replay!Pass123",
		}, nil)
		tok := decodeMap(t, res)["tokens"].(map[string]any)
		return tok["access_token"].(string), tok["refresh_token"].(string)
	}

	// 1. Stale token JTI revocation & replay rejection
	acc1, ref1 := login()
	if res := h.doPublic(t, "POST", "/v1/token/revoke", map[string]any{
		"token": acc1, "token_type_hint": "access_token",
		"client_id": "conc-app", "client_secret": cSecret,
	}, nil); res.Code != http.StatusOK {
		t.Fatalf("revoke JTI expected 200, got %d", res.Code)
	}
	if res := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + acc1}); res.Code != http.StatusUnauthorized {
		t.Fatalf("revoked JTI replay expected 401, got %d", res.Code)
	}

	// 2. Refresh reuse detection revokes entire token family
	refOK := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id": "conc-app", "client_secret": cSecret, "refresh_token": ref1,
	}, nil)
	if refOK.Code != http.StatusOK {
		t.Fatalf("refresh expected 200, got %d", refOK.Code)
	}
	ref2 := decodeMap(t, refOK)["refresh_token"].(string)
	if replay := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id": "conc-app", "client_secret": cSecret, "refresh_token": ref1,
	}, nil); replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh token expected 401, got %d", replay.Code)
	}
	if familyDead := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id": "conc-app", "client_secret": cSecret, "refresh_token": ref2,
	}, nil); familyDead.Code != http.StatusUnauthorized {
		t.Fatalf("refresh family must be dead after reuse, got %d", familyDead.Code)
	}

	// 3. Stale token cutoff across time boundary on role revocation
	accStale, _ := login()
	time.Sleep(1100 * time.Millisecond)
	if res := h.doAdmin(t, "DELETE", "/v1/admin/users/"+userID+"/roles/app-member", nil, bootstrap); res.Code != http.StatusOK {
		t.Fatalf("revoke role expected 200, got %d", res.Code)
	}
	if res := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + accStale}); res.Code != http.StatusUnauthorized {
		t.Fatalf("stale pre-revocation JWT expected 401 after role revocation, got %d", res.Code)
	}

	// 4. Concurrent revocation & token verification race stress test
	h.doAdmin(t, "POST", "/v1/admin/users/"+userID+"/roles", map[string]any{"role": "app-member"}, bootstrap)
	accLive, _ := login()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			switch idx % 4 {
			case 0:
				r := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + accLive})
				if r.Code >= 500 {
					errs <- fmt.Sprintf("users/me 5xx: %d", r.Code)
				}
			case 1:
				r := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{"permission": "app:use"}, map[string]string{"Authorization": "Bearer " + accLive})
				if r.Code >= 500 {
					errs <- fmt.Sprintf("authz/check 5xx: %d", r.Code)
				}
			case 2:
				_ = h.doAdmin(t, "POST", "/v1/admin/users/"+userID+"/roles", map[string]any{"role": "app-member"}, bootstrap)
				_ = h.doAdmin(t, "DELETE", "/v1/admin/users/"+userID+"/roles/app-member", nil, bootstrap)
			case 3:
				r := h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
					"token": accLive, "client_id": "conc-app", "client_secret": cSecret,
				}, nil)
				if r.Code >= 500 {
					errs <- fmt.Sprintf("introspect 5xx: %d", r.Code)
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

func TestSecurity_AdminAudiencePasswordRotationAndVerifiedEmail(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	// 1. Third-party app client restricted to ["crm-api"] vs admin-plane client with ["iam-admin"]
	crmRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "third-party-crm",
		"name":                "CRM",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile"},
		"allowed_audiences":   []string{"crm-api"},
	}, bootstrap)
	crmSecret := decodeMap(t, crmRes)["client_secret"].(string)

	admCliRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "admin-console-aud",
		"name":                "Admin Console",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	admSecret := decodeMap(t, admCliRes)["client_secret"].(string)

	// Weak/common password must be rejected
	if weakUser := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email": "weak@example.com", "password": "password123",
	}, bootstrap); weakUser.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for common compromised password, got %d: %s", weakUser.Code, weakUser.Body.String())
	}

	uRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email": "alice.hardened@example.com", "password": "Initial!Password99",
	}, bootstrap)
	aliceID := decodeMap(t, uRes)["id"].(string)
	h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "org:admin"}, bootstrap)

	login := func(cid, csec, pw string) (string, string) {
		res := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
			"client_id": cid, "client_secret": csec,
			"email": "alice.hardened@example.com", "password": pw,
		}, nil)
		if res.Code != http.StatusOK {
			t.Fatalf("login %s failed %d: %s", cid, res.Code, res.Body.String())
		}
		tok := decodeMap(t, res)["tokens"].(map[string]any)
		return tok["access_token"].(string), tok["refresh_token"].(string)
	}

	// Token from third-party-crm (aud: ["crm-api"]) MUST be rejected on /v1/admin/* even for org:admin!
	crmAcc, _ := login("third-party-crm", crmSecret, "Initial!Password99")
	if res := h.doAdmin(t, "GET", "/v1/admin/users", nil, map[string]string{"Authorization": "Bearer " + crmAcc}); res.Code != http.StatusForbidden {
		t.Fatalf("expected 403 audience mismatch for third-party crm-api token on admin API, got %d: %s", res.Code, res.Body.String())
	}

	// Token from a client with empty allowed_audiences MUST ALSO be rejected on /v1/admin/* even for org:admin!
	emptyAudRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "unscoped-web-app",
		"name":                "Unscoped Web",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password"},
		"allowed_scopes":      []string{"openid"},
	}, bootstrap)
	emptyAudSecret := decodeMap(t, emptyAudRes)["client_secret"].(string)
	emptyAudAcc, _ := login("unscoped-web-app", emptyAudSecret, "Initial!Password99")
	if res := h.doAdmin(t, "GET", "/v1/admin/users", nil, map[string]string{"Authorization": "Bearer " + emptyAudAcc}); res.Code != http.StatusForbidden {
		t.Fatalf("expected 403 audience mismatch for empty-audience token on admin API, got %d: %s", res.Code, res.Body.String())
	}

	// Token from admin-console-aud (aud: ["iam-admin"]) succeeds on /v1/admin/*
	admAcc, admRef := login("admin-console-aud", admSecret, "Initial!Password99")
	if res := h.doAdmin(t, "GET", "/v1/admin/users", nil, map[string]string{"Authorization": "Bearer " + admAcc}); res.Code != http.StatusOK {
		t.Fatalf("expected 200 for iam-admin audience token, got %d: %s", res.Code, res.Body.String())
	}

	// 2. Self-service password rotation: weak rejected, wrong current rejected, valid succeeds and revokes OTHER sessions while keeping active session
	if res := h.doPublic(t, "POST", "/v1/users/me/password", map[string]any{
		"current_password": "Wrong!Password1", "new_password": "Rotated!Password22",
	}, map[string]string{"Authorization": "Bearer " + admAcc}); res.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password expected 401, got %d", res.Code)
	}
	if res := h.doPublic(t, "POST", "/v1/users/me/password", map[string]any{
		"current_password": "Initial!Password99", "new_password": "password123",
	}, map[string]string{"Authorization": "Bearer " + admAcc}); res.Code != http.StatusBadRequest {
		t.Fatalf("weak new password expected 400, got %d", res.Code)
	}
	if res := h.doPublic(t, "POST", "/v1/users/me/password", map[string]any{
		"current_password": "Initial!Password99", "new_password": "Rotated!Password22",
	}, map[string]string{"Authorization": "Bearer " + admAcc}); res.Code != http.StatusOK {
		t.Fatalf("valid password rotation expected 200, got %d: %s", res.Code, res.Body.String())
	}
	// Current session still works, CRM session was revoked!
	if res := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + admAcc}); res.Code != http.StatusOK {
		t.Fatalf("current session should remain active after self-service password change, got %d", res.Code)
	}
	if res := h.doPublic(t, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + crmAcc}); res.Code != http.StatusUnauthorized {
		t.Fatalf("other crm session must be revoked after password change, got %d", res.Code)
	}
	// Refresh on kept session works and new password works
	if res := h.doPublic(t, "POST", "/v1/auth/refresh", map[string]any{
		"client_id": "admin-console-aud", "client_secret": admSecret, "refresh_token": admRef,
	}, nil); res.Code != http.StatusOK {
		t.Fatalf("kept session refresh expected 200, got %d", res.Code)
	}
	login("third-party-crm", crmSecret, "Rotated!Password22")

	// 3. Verified email enforcement client policy blocks unverified account login with 403 email_not_verified
	h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":              "verified-only-app",
		"name":                   "Verified Only",
		"client_type":            "confidential",
		"auth_method":            "client_secret_post",
		"allowed_grant_types":    []string{"password"},
		"allowed_scopes":         []string{"openid"},
		"require_verified_email": true,
	}, bootstrap)
	verCliRes := h.doAdmin(t, "POST", "/v1/admin/clients/verified-only-app/secrets/rotate", map[string]any{"revoke_previous": true}, bootstrap)
	verSecret := decodeMap(t, verCliRes)["client_secret"].(string)

	unverifiedLogin := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "verified-only-app", "client_secret": verSecret,
		"email": "alice.hardened@example.com", "password": "Rotated!Password22",
	}, nil)
	if unverifiedLogin.Code != http.StatusForbidden || decodeMap(t, unverifiedLogin)["error"] != "email_not_verified" {
		t.Fatalf("expected 403 email_not_verified for unverified user, got %d: %s", unverifiedLogin.Code, unverifiedLogin.Body.String())
	}
}

func TestSecurity_DisableBootstrapSecret(t *testing.T) {
	sharedStore := memory.NewStore()
	hSetup := newTestHarness(t, config.RegistrationAdminOnly, sharedStore)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := hSetup.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "locked-admin-ui",
		"name":                "Locked Admin UI",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password"},
		"allowed_scopes":      []string{"openid"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	cSecret := decodeMap(t, cRes)["client_secret"].(string)

	uRes := hSetup.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email": "locked.admin@example.com", "password": "Locked!AdminPass99",
	}, bootstrap)
	uid := decodeMap(t, uRes)["id"].(string)
	hSetup.doAdmin(t, "POST", "/v1/admin/users/"+uid+"/roles", map[string]any{"role": "org:admin"}, bootstrap)

	// Switch to hardened instance where DisableBootstrapSecret is true
	hLocked := newTestHarnessWithOptions(t, config.RegistrationAdminOnly, sharedStore, func(opts *httpapi.ServerOptions) {
		opts.DisableBootstrapSecret = true
	})

	// X-Admin-Secret MUST be rejected with 403 even if matching testAdminSecret
	if res := hLocked.doAdmin(t, "GET", "/v1/admin/users", nil, bootstrap); res.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when DisableBootstrapSecret=true, got %d: %s", res.Code, res.Body.String())
	}

	// Authenticated RBAC JWT with aud:["iam-admin"] continues working normally
	loginRes := hLocked.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "locked-admin-ui", "client_secret": cSecret,
		"email": "locked.admin@example.com", "password": "Locked!AdminPass99",
	}, nil)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("admin login expected 200, got %d: %s", loginRes.Code, loginRes.Body.String())
	}
	admJWT := decodeMap(t, loginRes)["tokens"].(map[string]any)["access_token"].(string)
	if res := hLocked.doAdmin(t, "GET", "/v1/admin/users", nil, map[string]string{"Authorization": "Bearer " + admJWT}); res.Code != http.StatusOK {
		t.Fatalf("RBAC JWT expected 200 with DisableBootstrapSecret=true, got %d: %s", res.Code, res.Body.String())
	}
}
