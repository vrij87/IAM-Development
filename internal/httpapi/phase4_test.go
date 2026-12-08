package httpapi_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/social"
	"github.com/org/identity-service/pkg/jwt"
)

func TestPhase4_StrictOIDCDiscoveryPKCENonceUserInfoAndAdminMetrics(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	// 1. OIDC Discovery advertises S256-only PKCE and authorization_code-only response_type
	discRes := h.doPublic(t, "GET", "/.well-known/openid-configuration", nil, nil)
	if discRes.Code != http.StatusOK {
		t.Fatalf("OIDC discovery expected 200, got %d: %s", discRes.Code, discRes.Body.String())
	}
	disc := decodeMap(t, discRes)
	if disc["issuer"] != "https://identity.internal" || disc["userinfo_endpoint"] != "https://identity.internal/userinfo" {
		t.Fatalf("unexpected OIDC discovery endpoints: %v", disc)
	}
	codeMethods := disc["code_challenge_methods_supported"].([]any)
	if len(codeMethods) != 1 || codeMethods[0] != "S256" {
		t.Fatalf("expected strict S256-only PKCE support, got %v", codeMethods)
	}
	respTypes := disc["response_types_supported"].([]any)
	if len(respTypes) != 1 || respTypes[0] != "code" {
		t.Fatalf("expected strict response_types_supported=[code], got %v", respTypes)
	}

	// Provision OIDC confidential client + public PKCE client + user
	cliRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "oidc-portal",
		"name":                "OIDC Portal",
		"client_type":         "public",
		"auth_method":         "none",
		"redirect_uris":       []string{"https://app.example.com/cb"},
		"allowed_grant_types": []string{"password", "authorization_code", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile", "email"},
	}, bootstrap)
	if cliRes.Code != http.StatusCreated {
		t.Fatalf("create oidc client failed: %d: %s", cliRes.Code, cliRes.Body.String())
	}

	m2mRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "oidc-m2m",
		"name":                "OIDC M2M",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"client_credentials"},
		"allowed_scopes":      []string{"openid"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	m2mSecret := decodeMap(t, m2mRes)["client_secret"].(string)

	uRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "oidc.alice@example.com",
		"password":     "OIDCSecure!Pass99",
		"display_name": "Alice OIDC",
		"given_name":   "Alice",
		"family_name":  "Smith",
	}, bootstrap)
	if uRes.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d: %s", uRes.Code, uRes.Body.String())
	}

	// Login with ONLY "openid" (no profile, no email) -> id_token and /userinfo must omit email & profile fields
	loginRes := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "oidc-portal",
		"email":     "oidc.alice@example.com",
		"password":  "OIDCSecure!Pass99",
		"scope":     "openid",
	}, nil)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", loginRes.Code, loginRes.Body.String())
	}
	loginToks := decodeMap(t, loginRes)["tokens"].(map[string]any)
	openidOnlyAcc := loginToks["access_token"].(string)
	if loginToks["id_token"] == nil || loginToks["id_token"].(string) == "" {
		t.Fatalf("expected id_token when openid scope granted")
	}

	// Verify /userinfo with "openid" only returns sub (no email/name)
	uiMin := h.doPublic(t, "GET", "/userinfo", nil, map[string]string{"Authorization": "Bearer " + openidOnlyAcc})
	if uiMin.Code != http.StatusOK {
		t.Fatalf("GET /userinfo expected 200, got %d: %s", uiMin.Code, uiMin.Body.String())
	}
	uiMinMap := decodeMap(t, uiMin)
	if uiMinMap["sub"] == nil || uiMinMap["email"] != nil || uiMinMap["name"] != nil {
		t.Fatalf("unrequested email/name leaked on openid-only /userinfo: %v", uiMinMap)
	}

	// Token WITHOUT "openid" scope must get 403 insufficient_scope on /userinfo
	profileOnlyRes := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "oidc-portal",
		"email":     "oidc.alice@example.com",
		"password":  "OIDCSecure!Pass99",
		"scope":     "profile",
	}, nil)
	profileOnlyMap := decodeMap(t, profileOnlyRes)["tokens"].(map[string]any)
	if profileOnlyMap["id_token"] != nil {
		t.Fatalf("expected NO id_token when openid scope was omitted, got %v", profileOnlyMap["id_token"])
	}
	if res := h.doPublic(t, "GET", "/userinfo", nil, map[string]string{"Authorization": "Bearer " + profileOnlyMap["access_token"].(string)}); res.Code != http.StatusForbidden {
		t.Fatalf("expected 403 insufficient_scope on /userinfo without openid scope, got %d", res.Code)
	}

	// M2M client_credentials token with openid scope must STILL be rejected on /userinfo (interactive user required)
	m2mTokRes := h.doPublic(t, "POST", "/v1/token/client-credentials", map[string]any{
		"client_id": "oidc-m2m", "client_secret": m2mSecret, "scope": "openid",
	}, nil)
	m2mAcc := decodeMap(t, m2mTokRes)["access_token"].(string)
	if res := h.doPublic(t, "GET", "/userinfo", nil, map[string]string{"Authorization": "Bearer " + m2mAcc}); res.Code != http.StatusForbidden {
		t.Fatalf("M2M token must be rejected on /userinfo with 403, got %d", res.Code)
	}

	// 2. Full OIDC Authorization Code + S256 PKCE + Nonce exchange with full openid profile email scopes
	verifier := "oidc-s256-pkce-code-verifier-high-entropy-2026-string"
	challenge := social.ComputePKCEChallengeS256(verifier)
	nonce := "oidc-replay-guard-nonce-987654"

	authzRes := h.doPublic(t, "POST", "/v1/oauth/authorize", map[string]any{
		"client_id":             "oidc-portal",
		"redirect_uri":          "https://app.example.com/cb",
		"scope":                 "openid profile email",
		"state":                 "st-1",
		"nonce":                 nonce,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}, map[string]string{"Authorization": "Bearer " + openidOnlyAcc})
	if authzRes.Code != http.StatusOK {
		t.Fatalf("authorize expected 200, got %d: %s", authzRes.Code, authzRes.Body.String())
	}
	code := decodeMap(t, authzRes)["code"].(string)

	exchForm := url.Values{}
	exchForm.Set("grant_type", "authorization_code")
	exchForm.Set("client_id", "oidc-portal")
	exchForm.Set("code", code)
	exchForm.Set("redirect_uri", "https://app.example.com/cb")
	exchForm.Set("code_verifier", verifier)
	exchRes := h.doPublicForm(t, "/v1/oauth/token", exchForm)
	if exchRes.Code != http.StatusOK {
		t.Fatalf("token exchange expected 200, got %d: %s", exchRes.Code, exchRes.Body.String())
	}
	tokResp := decodeMap(t, exchRes)
	exchAcc := tokResp["access_token"].(string)
	exchIDToken := tokResp["id_token"].(string)

	// Reusing the authorization code MUST fail
	if replayCode := h.doPublicForm(t, "/v1/oauth/token", exchForm); replayCode.Code == http.StatusOK {
		t.Fatalf("reused authorization code must fail, got 200")
	}

	// Verify id_token nonce, aud=oidc-portal, at_hash, and email/profile claims
	idClaims := decodeIDTokenUnverified(t, exchIDToken)
	if idClaims.Audience != "oidc-portal" || idClaims.Nonce != nonce || idClaims.ATHash != jwt.ComputeATHash(exchAcc) {
		t.Fatalf("id_token claims mismatch: %+v", idClaims)
	}
	if idClaims.Email != "oidc.alice@example.com" || idClaims.Name != "Alice OIDC" {
		t.Fatalf("expected scoped email & profile in id_token, got %+v", idClaims)
	}

	// Verify /userinfo with full openid+profile+email scopes
	uiFull := h.doPublic(t, "POST", "/userinfo", nil, map[string]string{"Authorization": "Bearer " + exchAcc})
	if uiFull.Code != http.StatusOK {
		t.Fatalf("POST /userinfo expected 200, got %d: %s", uiFull.Code, uiFull.Body.String())
	}
	uiFullMap := decodeMap(t, uiFull)
	if uiFullMap["email"] != "oidc.alice@example.com" || uiFullMap["given_name"] != "Alice" || uiFullMap["family_name"] != "Smith" {
		t.Fatalf("expected email and profile claims on /userinfo, got %v", uiFullMap)
	}

	// 3. Admin-only security /metrics isolation & Prometheus exposition
	if pubMetrics := h.doPublic(t, "GET", "/metrics", nil, nil); pubMetrics.Code != http.StatusNotFound {
		t.Fatalf("public listener MUST NOT expose /metrics (expected 404), got %d", pubMetrics.Code)
	}
	// Trigger failed login + invalid admin secret + audit verify to populate counters
	_ = h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id": "oidc-portal", "email": "oidc.alice@example.com", "password": "WrongPassword!1",
	}, nil)
	if denyRes := h.doAdmin(t, "GET", "/metrics", nil, map[string]string{"X-Admin-Secret": "wrong"}); denyRes.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid secret on /metrics, got %d", denyRes.Code)
	}
	_ = h.doAdmin(t, "GET", "/v1/admin/audit-logs/verify", nil, bootstrap)

	metRes := h.doAdmin(t, "GET", "/metrics", nil, bootstrap)
	if metRes.Code != http.StatusOK {
		t.Fatalf("admin GET /metrics expected 200, got %d: %s", metRes.Code, metRes.Body.String())
	}
	body := metRes.Body.String()
	for _, needle := range []string{
		`iam_http_requests_total{plane="public"`,
		`iam_http_requests_total{plane="admin"`,
		`iam_auth_login_total{outcome="success"}`,
		`iam_admin_access_denied_total{reason="invalid_admin_secret"}`,
		`iam_audit_verify_total{outcome="valid"}`,
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("expected Prometheus counter %q in /metrics output:\n%s", needle, body)
		}
	}
}

func (h *testHarness) doPublicForm(t *testing.T, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.0.2.10:12345"
	rec := httptest.NewRecorder()
	h.publicHandler.ServeHTTP(rec, req)
	return rec
}

func decodeIDTokenUnverified(t *testing.T, raw string) jwt.IDTokenClaims {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT parts: %d", len(parts))
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode id_token payload: %v", err)
	}
	var c jwt.IDTokenClaims
	if err := json.Unmarshal(payloadBytes, &c); err != nil {
		t.Fatalf("unmarshal id_token: %v", err)
	}
	return c
}
