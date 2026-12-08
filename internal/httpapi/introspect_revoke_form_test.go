package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/org/identity-service/internal/config"
)

func doPublicForm(t *testing.T, handler http.Handler, path, contentType string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	if contentType == "" {
		contentType = "application/x-www-form-urlencoded"
	}
	req.Header.Set("Content-Type", contentType)
	req.RemoteAddr = "192.0.2.10:12345"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestIntrospectAndRevoke_FormUrlencodedAndJSON(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	adminHdr := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Provision a client_secret_basic client and a client_secret_post client
	basicCli := decodeMap(t, h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "kong-gw-basic",
		"name":                "Kong Gateway Basic",
		"client_type":         "confidential",
		"auth_method":         "client_secret_basic",
		"allowed_grant_types": []string{"password", "refresh_token", "client_credentials"},
		"allowed_scopes":      []string{"openid", "profile"},
	}, adminHdr))
	basicSecret := basicCli["client_secret"].(string)

	postCli := decodeMap(t, h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "envoy-gw-post",
		"name":                "Envoy Gateway Post",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile"},
	}, adminHdr))
	postSecret := postCli["client_secret"].(string)

	h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":    "gw.user@example.com",
		"password": "Gateway!UserPass99",
	}, adminHdr)

	// Mint user tokens for kong-gw-basic (using client_secret_basic)
	loginBasicRec := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"email":    "gw.user@example.com",
		"password": "Gateway!UserPass99",
	}, map[string]string{
		"Authorization": basicAuthHeader("kong-gw-basic", basicSecret),
	})
	if loginBasicRec.Code != http.StatusOK {
		t.Fatalf("loginBasic expected 200, got %d: %s", loginBasicRec.Code, loginBasicRec.Body.String())
	}
	loginBasic := decodeMap(t, loginBasicRec)["tokens"].(map[string]any)
	basicAccess := loginBasic["access_token"].(string)
	basicRefresh := loginBasic["refresh_token"].(string)

	// Mint user tokens for envoy-gw-post (using client_secret_post)
	loginPostRec := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
		"client_id":     "envoy-gw-post",
		"client_secret": postSecret,
		"email":         "gw.user@example.com",
		"password":      "Gateway!UserPass99",
	}, nil)
	if loginPostRec.Code != http.StatusOK {
		t.Fatalf("loginPost expected 200, got %d: %s", loginPostRec.Code, loginPostRec.Body.String())
	}
	loginPost := decodeMap(t, loginPostRec)["tokens"].(map[string]any)
	postAccess := loginPost["access_token"].(string)

	// 1. Form-urlencoded introspection with HTTP Basic Auth (RFC 7662)
	formIntroBasic := doPublicForm(t, h.publicHandler, "/v1/token/introspect", "application/x-www-form-urlencoded", url.Values{
		"token":           {basicAccess},
		"token_type_hint": {"access_token"},
	}, map[string]string{
		"Authorization": basicAuthHeader("kong-gw-basic", basicSecret),
	})
	if formIntroBasic.Code != http.StatusOK {
		t.Fatalf("form introspect (basic) expected 200, got %d: %s", formIntroBasic.Code, formIntroBasic.Body.String())
	}
	if got := decodeMap(t, formIntroBasic); got["active"] != true || got["client_id"] != "kong-gw-basic" {
		t.Fatalf("expected active=true for kong-gw-basic, got %v", got)
	}

	// 2. Form-urlencoded (; charset=utf-8) introspection with client_secret_post body credentials
	formIntroPost := doPublicForm(t, h.publicHandler, "/v1/token/introspect", "application/x-www-form-urlencoded; charset=utf-8", url.Values{
		"token":           {postAccess},
		"token_type_hint": {"access_token"},
		"client_id":       {"envoy-gw-post"},
		"client_secret":   {postSecret},
	}, nil)
	if formIntroPost.Code != http.StatusOK {
		t.Fatalf("form introspect (post) expected 200, got %d: %s", formIntroPost.Code, formIntroPost.Body.String())
	}
	if got := decodeMap(t, formIntroPost); got["active"] != true || got["client_id"] != "envoy-gw-post" {
		t.Fatalf("expected active=true for envoy-gw-post, got %v", got)
	}

	// 3. JSON introspection continues to work (including optional token_type_hint)
	jsonIntro := h.doPublic(t, "POST", "/v1/token/introspect", map[string]any{
		"token":           basicAccess,
		"token_type_hint": "access_token",
	}, map[string]string{
		"Authorization": basicAuthHeader("kong-gw-basic", basicSecret),
	})
	if jsonIntro.Code != http.StatusOK || decodeMap(t, jsonIntro)["active"] != true {
		t.Fatalf("json introspect failed: %d %s", jsonIntro.Code, jsonIntro.Body.String())
	}

	// 4. Malformed form body fails cleanly with 400 invalid_request
	badReq := httptest.NewRequest(http.MethodPost, "/v1/token/revoke", strings.NewReader("token=%zz"))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.Header.Set("Authorization", basicAuthHeader("kong-gw-basic", basicSecret))
	badRec := httptest.NewRecorder()
	h.publicHandler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("malformed form expected 400, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 5. Form-urlencoded revocation of access token with HTTP Basic Auth (RFC 7009)
	formRevokeBasic := doPublicForm(t, h.publicHandler, "/v1/token/revoke", "application/x-www-form-urlencoded", url.Values{
		"token":           {basicAccess},
		"token_type_hint": {"access_token"},
	}, map[string]string{
		"Authorization": basicAuthHeader("kong-gw-basic", basicSecret),
	})
	if formRevokeBasic.Code != http.StatusOK || decodeMap(t, formRevokeBasic)["revoked"] != true {
		t.Fatalf("form revoke access token expected 200 revoked=true, got %d: %s", formRevokeBasic.Code, formRevokeBasic.Body.String())
	}

	// Verify revoked access token now introspects as active=false via form-urlencoded
	afterIntro := doPublicForm(t, h.publicHandler, "/v1/token/introspect", "application/x-www-form-urlencoded", url.Values{
		"token": {basicAccess},
	}, map[string]string{
		"Authorization": basicAuthHeader("kong-gw-basic", basicSecret),
	})
	if got := decodeMap(t, afterIntro); got["active"] != false {
		t.Fatalf("expected active=false after form revocation, got %v", got)
	}

	// 6. Form-urlencoded revocation of refresh token + verify refresh fails
	formRevokeRefresh := doPublicForm(t, h.publicHandler, "/v1/token/revoke", "application/x-www-form-urlencoded; charset=utf-8", url.Values{
		"token":           {basicRefresh},
		"token_type_hint": {"refresh_token"},
	}, map[string]string{
		"Authorization": basicAuthHeader("kong-gw-basic", basicSecret),
	})
	if formRevokeRefresh.Code != http.StatusOK || decodeMap(t, formRevokeRefresh)["revoked"] != true {
		t.Fatalf("form revoke refresh token failed: %d %s", formRevokeRefresh.Code, formRevokeRefresh.Body.String())
	}
	refreshRes := doPublicForm(t, h.publicHandler, "/v1/oauth/token", "application/x-www-form-urlencoded", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {basicRefresh},
	}, map[string]string{
		"Authorization": basicAuthHeader("kong-gw-basic", basicSecret),
	})
	if refreshRes.Code != http.StatusUnauthorized {
		t.Fatalf("revoked refresh token expected 401 on /v1/oauth/token, got %d: %s", refreshRes.Code, refreshRes.Body.String())
	}

	// 7. Form-urlencoded revocation with client_secret_post body credentials
	formRevokePost := doPublicForm(t, h.publicHandler, "/v1/token/revoke", "application/x-www-form-urlencoded", url.Values{
		"token":           {postAccess},
		"token_type_hint": {"access_token"},
		"client_id":       {"envoy-gw-post"},
		"client_secret":   {postSecret},
	}, nil)
	if formRevokePost.Code != http.StatusOK || decodeMap(t, formRevokePost)["revoked"] != true {
		t.Fatalf("form revoke (post) expected 200 revoked=true, got %d: %s", formRevokePost.Code, formRevokePost.Body.String())
	}
	postAfterIntro := doPublicForm(t, h.publicHandler, "/v1/token/introspect", "application/x-www-form-urlencoded", url.Values{
		"token":         {postAccess},
		"client_id":     {"envoy-gw-post"},
		"client_secret": {postSecret},
	}, nil)
	if got := decodeMap(t, postAfterIntro); got["active"] != false {
		t.Fatalf("expected active=false for post client after revocation, got %v", got)
	}
}
