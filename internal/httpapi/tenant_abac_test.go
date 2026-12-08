package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/org/identity-service/internal/config"
)

func TestPriority4_TenantIsolationAndABAC(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Provision Tenant Alpha (acme) and Tenant Beta (globex)
	acmeRes := h.doAdmin(t, "POST", "/v1/admin/tenants", map[string]any{"slug": "acme", "name": "Acme Corp"}, bootstrap)
	if acmeRes.Code != http.StatusCreated {
		t.Fatalf("create acme tenant failed %d: %s", acmeRes.Code, acmeRes.Body.String())
	}
	acmeID := decodeMap(t, acmeRes)["id"].(string)

	globexRes := h.doAdmin(t, "POST", "/v1/admin/tenants", map[string]any{"slug": "globex", "name": "Globex Corp"}, bootstrap)
	globexID := decodeMap(t, globexRes)["id"].(string)

	// Provision app clients per tenant
	acmeCliRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"tenant_id":           acmeID,
		"application_slug":    "acme-docs",
		"client_id":           "acme-web",
		"name":                "Acme Web",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password"},
		"allowed_scopes":      []string{"openid", "profile"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	acmeSecret := decodeMap(t, acmeCliRes)["client_secret"].(string)

	globexCliRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"tenant_id":           globexID,
		"application_slug":    "globex-docs",
		"client_id":           "globex-web",
		"name":                "Globex Web",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password"},
		"allowed_scopes":      []string{"openid", "profile"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	_ = globexCliRes

	// Provision Alice in Acme and Bob in Globex
	aliceRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"tenant_id": acmeID, "email": "alice@acme.io", "password": "TenantPass!123",
	}, bootstrap)
	aliceID := decodeMap(t, aliceRes)["id"].(string)

	bobRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"tenant_id": globexID, "email": "bob@globex.io", "password": "TenantPass!123",
	}, bootstrap)
	bobID := decodeMap(t, bobRes)["id"].(string)

	// Tenant-scoped roles & groups
	h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "doc:edit"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "wire:transfer"}, bootstrap)

	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{
		"tenant_id":   acmeID,
		"name":        "acme-tenant-admin",
		"permissions": []string{"iam:users:read", "iam:users:write", "iam:roles:write", "doc:edit"},
	}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/groups", map[string]any{"tenant_id": acmeID, "name": "acme-staff"}, bootstrap)

	// Cross-tenant RBAC assignment & group membership MUST fail (403)
	if res := h.doAdmin(t, "POST", "/v1/admin/users/"+bobID+"/roles", map[string]any{"role": "acme-tenant-admin"}, bootstrap); res.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant user role assignment expected 403, got %d: %s", res.Code, res.Body.String())
	}
	if res := h.doAdmin(t, "POST", "/v1/admin/groups/acme-staff/members", map[string]any{"user_id": bobID}, bootstrap); res.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant group add expected 403, got %d: %s", res.Code, res.Body.String())
	}

	// Make Alice tenant admin inside Acme & verify JWT contains acmeID tenant_id claim
	h.doAdmin(t, "POST", "/v1/admin/users/"+aliceID+"/roles", map[string]any{"role": "acme-tenant-admin"}, bootstrap)
	loginAlice := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "acme-web", "client_secret": acmeSecret,
		"email": "alice@acme.io", "password": "TenantPass!123",
	}, nil)
	aliceJWT := decodeMap(t, loginAlice)["tokens"].(map[string]any)["access_token"].(string)
	if claims := decodeJWTClaimsUnverified(t, aliceJWT); claims.TenantID != acmeID {
		t.Fatalf("expected JWT tenant_id=%s, got %q", acmeID, claims.TenantID)
	}

	// Acme tenant admin Alice CANNOT inspect/mutate Bob in Globex tenant or check Bob via /v1/authz/check
	aliceHdr := map[string]string{"Authorization": "Bearer " + aliceJWT}
	if res := h.doAdmin(t, "GET", "/v1/admin/users/"+bobID+"/attributes", nil, aliceHdr); res.Code != http.StatusForbidden {
		t.Fatalf("acme admin inspecting globex user attributes expected 403, got %d", res.Code)
	}
	if res := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{"user_id": bobID, "permission": "doc:edit"}, aliceHdr); res.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant /v1/authz/check expected 403, got %d", res.Code)
	}

	// ABAC: provision Charlie in Acme with no RBAC roles, attach attributes, create ABAC allow & deny policies
	charlieRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"tenant_id": acmeID, "email": "charlie@acme.io", "password": "TenantPass!123",
	}, bootstrap)
	charlieID := decodeMap(t, charlieRes)["id"].(string)

	h.doAdmin(t, "PUT", "/v1/admin/users/"+charlieID+"/attributes", map[string]any{
		"attributes": map[string]any{
			"department": "finance",
			"clearance":  3,
			"region":     "eu-west",
		},
	}, aliceHdr)

	// Allow doc:edit when owner == subject.id AND subject.clearance >= 3 AND subject.department == "finance"
	polAllow := h.doAdmin(t, "POST", "/v1/admin/policies", map[string]any{
		"tenant_id":  acmeID,
		"name":       "owner-clearance-edit",
		"effect":     "allow",
		"permission": "doc:edit",
		"priority":   10,
		"condition": map[string]any{
			"all": []map[string]any{
				{"field": "resource.owner_id", "op": "eq", "value_from": "subject.id"},
				{"field": "subject.clearance", "op": "gte", "value": 3},
				{"field": "subject.department", "op": "eq", "value": "finance"},
			},
		},
	}, bootstrap)
	if polAllow.Code != http.StatusCreated {
		t.Fatalf("create allow ABAC policy expected 201, got %d: %s", polAllow.Code, polAllow.Body.String())
	}

	// Deny wire:transfer when environment.mfa_verified == false OR IP not in corporate CIDR
	polDeny := h.doAdmin(t, "POST", "/v1/admin/policies", map[string]any{
		"tenant_id":  acmeID,
		"name":       "wire-require-mfa-and-cidr",
		"effect":     "deny",
		"permission": "wire:transfer",
		"priority":   5,
		"condition": map[string]any{
			"any": []map[string]any{
				{"field": "environment.mfa_verified", "op": "eq", "value": false},
				{"not": map[string]any{"field": "environment.ip", "op": "cidr", "value": "10.0.0.0/8"}},
			},
		},
	}, bootstrap)
	if polDeny.Code != http.StatusCreated {
		t.Fatalf("create deny ABAC policy expected 201, got %d: %s", polDeny.Code, polDeny.Body.String())
	}

	charlieJWT := decodeMap(t, h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "acme-web", "client_secret": acmeSecret,
		"email": "charlie@acme.io", "password": "TenantPass!123",
	}, nil))["tokens"].(map[string]any)["access_token"].(string)
	charlieHdr := map[string]string{"Authorization": "Bearer " + charlieJWT}

	// Charlie owns resource -> ABAC allows doc:edit!
	chkOwn := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission": "doc:edit",
		"resource":   map[string]any{"owner_id": charlieID},
	}, charlieHdr)
	ownMap := decodeMap(t, chkOwn)
	if ownMap["allowed"] != true || ownMap["matched_policy"] != "owner-clearance-edit" {
		t.Fatalf("expected ABAC owner-clearance-edit allow, got %s", chkOwn.Body.String())
	}

	// Different owner -> denied
	chkOther := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission": "doc:edit",
		"resource":   map[string]any{"owner_id": aliceID},
	}, charlieHdr)
	if decodeMap(t, chkOther)["allowed"] != false {
		t.Fatalf("expected denial when resource owner != subject.id, got %s", chkOther.Body.String())
	}

	// wire:transfer without MFA & outside corporate CIDR -> abac_denied
	chkWire := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{
		"permission": "wire:transfer",
	}, charlieHdr)
	wireMap := decodeMap(t, chkWire)
	if wireMap["allowed"] != false || wireMap["reason"] != "abac_denied" {
		t.Fatalf("expected abac_denied for wire:transfer, got %s", chkWire.Body.String())
	}
}
