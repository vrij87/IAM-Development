package httpapi_test

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/social"
	"github.com/org/identity-service/pkg/jwt"
	"github.com/pquerna/otp/totp"
)

func extractHiddenInput(t *testing.T, htmlBody, name string) string {
	t.Helper()
	re := regexp.MustCompile(`<input[^>]*name="` + regexp.QuoteMeta(name) + `"[^>]*value="([^"]*)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("failed to find hidden input %q in HTML:\n%s", name, htmlBody)
	}
	return html.UnescapeString(m[1])
}

func doAuthorizeFormPost(t *testing.T, handler http.Handler, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.0.2.10:12345"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestBrowserAuthorize_OIDCRedirectFlowPKCEMFAAndSecurity(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Verify OIDC Discovery points authorization_endpoint to /authorize
	disc := decodeMap(t, h.doPublic(t, "GET", "/.well-known/openid-configuration", nil, nil))
	if disc["authorization_endpoint"] != "https://identity.internal/authorize" {
		t.Fatalf("expected discovery authorization_endpoint=https://identity.internal/authorize, got %v", disc["authorization_endpoint"])
	}

	// Provision a standard OIDC SPA client with ONLY authorization_code + refresh_token (no password grant!)
	cliRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "oidc-spa-web",
		"name":                "Website SPA",
		"client_type":         "public",
		"auth_method":         "none",
		"redirect_uris":       []string{"https://spa.example.com/callback"},
		"allowed_grant_types": []string{"authorization_code", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile", "email"},
	}, bootstrap)
	if cliRes.Code != http.StatusCreated {
		t.Fatalf("create oidc-spa-web expected 201, got %d: %s", cliRes.Code, cliRes.Body.String())
	}

	uRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email":        "browser.user@example.com",
		"password":     "Browser!AuthPass99",
		"display_name": "Browser User",
	}, bootstrap)
	if uRes.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d", uRes.Code)
	}

	verifier := "browser-redirect-pkce-verifier-with-sufficient-entropy-2026"
	challenge := social.ComputePKCEChallengeS256(verifier)

	// 1. Open-redirect defense: unregistered redirect_uri MUST NOT return 302
	badRedir := h.doPublic(t, "GET", "/authorize?response_type=code&client_id=oidc-spa-web&redirect_uri="+url.QueryEscape("https://evil.example/steal")+"&code_challenge="+challenge+"&code_challenge_method=S256", nil, nil)
	if badRedir.Code != http.StatusBadRequest || badRedir.Header().Get("Location") != "" {
		t.Fatalf("untrusted redirect_uri must return 400 with no Location header, got %d (%q)", badRedir.Code, badRedir.Header().Get("Location"))
	}

	// 2. Allowlisted redirect_uri rejects implicit/plain flows via 302 error redirect
	badPKCE := h.doPublic(t, "GET", "/authorize?response_type=code&client_id=oidc-spa-web&redirect_uri="+url.QueryEscape("https://spa.example.com/callback")+"&code_challenge="+challenge+"&code_challenge_method=plain&state=st-err", nil, nil)
	if badPKCE.Code != http.StatusFound || !strings.Contains(badPKCE.Header().Get("Location"), "error=invalid_request") || !strings.Contains(badPKCE.Header().Get("Location"), "state=st-err") {
		t.Fatalf("plain PKCE expected 302 error=invalid_request redirect, got %d (%q)", badPKCE.Code, badPKCE.Header().Get("Location"))
	}

	// 3. Valid GET /authorize renders strict CSP/anti-CSRF HTML form
	authQ := url.Values{}
	authQ.Set("response_type", "code")
	authQ.Set("client_id", "oidc-spa-web")
	authQ.Set("redirect_uri", "https://spa.example.com/callback")
	authQ.Set("scope", "openid profile email")
	authQ.Set("code_challenge", challenge)
	authQ.Set("code_challenge_method", "S256")
	authQ.Set("state", "spa-state-123")
	authQ.Set("nonce", "spa-nonce-456")

	getAuth := h.doPublic(t, "GET", "/authorize?"+authQ.Encode(), nil, nil)
	if getAuth.Code != http.StatusOK {
		t.Fatalf("GET /authorize expected 200, got %d: %s", getAuth.Code, getAuth.Body.String())
	}
	csp := getAuth.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'none'") || !strings.Contains(csp, "form-action 'self' https://spa.example.com") {
		t.Fatalf("unexpected authorize CSP: %q", csp)
	}
	cookies := getAuth.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected HttpOnly CSRF cookie on GET /authorize")
	}
	bodyHTML := getAuth.Body.String()
	sealedTx := extractHiddenInput(t, bodyHTML, "tx")
	csrfTok := extractHiddenInput(t, bodyHTML, "csrf_token")

	// 4. CSRF & tampered tx defense: missing cookie or tampered tx fails with 403
	csrfForm := url.Values{}
	csrfForm.Set("tx", sealedTx)
	csrfForm.Set("csrf_token", csrfTok)
	csrfForm.Set("email", "browser.user@example.com")
	csrfForm.Set("password", "Browser!AuthPass99")
	if noCookie := doAuthorizeFormPost(t, h.publicHandler, csrfForm, nil); noCookie.Code != http.StatusForbidden {
		t.Fatalf("POST /authorize without CSRF cookie expected 403, got %d", noCookie.Code)
	}
	tamperForm := url.Values{}
	tamperForm.Set("tx", sealedTx+"A")
	tamperForm.Set("csrf_token", csrfTok)
	if tampered := doAuthorizeFormPost(t, h.publicHandler, tamperForm, cookies); tampered.Code != http.StatusForbidden {
		t.Fatalf("POST /authorize with tampered sealed tx expected 403, got %d", tampered.Code)
	}

	// 5. Wrong password renders 401 generic error, valid password redirects 302 with code & state
	badPwForm := url.Values{}
	badPwForm.Set("tx", sealedTx)
	badPwForm.Set("csrf_token", csrfTok)
	badPwForm.Set("email", "browser.user@example.com")
	badPwForm.Set("password", "Wrong!Pass1")
	if badPw := doAuthorizeFormPost(t, h.publicHandler, badPwForm, cookies); badPw.Code != http.StatusUnauthorized || !strings.Contains(badPw.Body.String(), "Invalid email or password") {
		t.Fatalf("wrong password expected 401 generic error HTML, got %d", badPw.Code)
	}

	okRec := doAuthorizeFormPost(t, h.publicHandler, csrfForm, cookies)
	if okRec.Code != http.StatusFound {
		t.Fatalf("valid POST /authorize expected 302 Found, got %d: %s", okRec.Code, okRec.Body.String())
	}
	loc, err := url.Parse(okRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location header: %v", err)
	}
	if loc.Scheme != "https" || loc.Host != "spa.example.com" || loc.Path != "/callback" || loc.Query().Get("state") != "spa-state-123" {
		t.Fatalf("unexpected callback redirect URL: %s", loc.String())
	}
	authCode := loc.Query().Get("code")
	if authCode == "" {
		t.Fatalf("expected non-empty code in redirect URL %s", loc.String())
	}

	// 6. Standard OAuth 2.1 form exchange yields access_token, id_token (with nonce & at_hash), and works on /userinfo
	tokForm := url.Values{}
	tokForm.Set("grant_type", "authorization_code")
	tokForm.Set("client_id", "oidc-spa-web")
	tokForm.Set("code", authCode)
	tokForm.Set("redirect_uri", "https://spa.example.com/callback")
	tokForm.Set("code_verifier", verifier)
	tokRec := h.doPublicForm(t, "/v1/oauth/token", tokForm)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange expected 200, got %d: %s", tokRec.Code, tokRec.Body.String())
	}
	tokData := decodeMap(t, tokRec)
	idClaims := decodeIDTokenUnverified(t, tokData["id_token"].(string))
	if idClaims.Nonce != "spa-nonce-456" || idClaims.ATHash != jwt.ComputeATHash(tokData["access_token"].(string)) {
		t.Fatalf("unexpected OIDC id_token claims from browser redirect flow: %+v", idClaims)
	}
	accTok := tokData["access_token"].(string)
	uiRes := h.doPublic(t, "GET", "/userinfo", nil, map[string]string{"Authorization": "Bearer " + accTok})
	if uiRes.Code != http.StatusOK || decodeMap(t, uiRes)["email"] != "browser.user@example.com" {
		t.Fatalf("/userinfo failed after browser authorize flow: %d %s", uiRes.Code, uiRes.Body.String())
	}

	// 7. Cancel button redirects with error=access_denied
	getCancel := h.doPublic(t, "GET", "/authorize?"+authQ.Encode(), nil, nil)
	cancelCookies := getCancel.Result().Cookies()
	cancelHTML := getCancel.Body.String()
	cancelForm := url.Values{}
	cancelForm.Set("tx", extractHiddenInput(t, cancelHTML, "tx"))
	cancelForm.Set("csrf_token", extractHiddenInput(t, cancelHTML, "csrf_token"))
	cancelForm.Set("action", "deny")
	denyRec := doAuthorizeFormPost(t, h.publicHandler, cancelForm, cancelCookies)
	if denyRec.Code != http.StatusFound || !strings.Contains(denyRec.Header().Get("Location"), "error=access_denied") {
		t.Fatalf("deny action expected 302 error=access_denied, got %d (%q)", denyRec.Code, denyRec.Header().Get("Location"))
	}

	// 8. Enroll TOTP MFA -> Browser Authorize steps cleanly through MFA challenge HTML -> 302 code -> amr=["pwd","mfa"]
	enr := h.doPublic(t, "POST", "/v1/auth/mfa/enroll", nil, map[string]string{"Authorization": "Bearer " + accTok})
	totpSec := decodeMap(t, enr)["secret"].(string)
	c1, _ := totp.GenerateCode(totpSec, time.Now().UTC())
	conf := h.doPublic(t, "POST", "/v1/auth/mfa/confirm", map[string]any{"code": c1}, map[string]string{"Authorization": "Bearer " + accTok})
	recCodes := decodeMap(t, conf)["recovery_codes"].([]any)

	getMFA := h.doPublic(t, "GET", "/authorize?"+authQ.Encode(), nil, nil)
	mfaCookies := getMFA.Result().Cookies()
	mfaInitHTML := getMFA.Body.String()
	loginStepForm := url.Values{}
	loginStepForm.Set("tx", extractHiddenInput(t, mfaInitHTML, "tx"))
	loginStepForm.Set("csrf_token", extractHiddenInput(t, mfaInitHTML, "csrf_token"))
	loginStepForm.Set("email", "browser.user@example.com")
	loginStepForm.Set("password", "Browser!AuthPass99")

	mfaPrompt := doAuthorizeFormPost(t, h.publicHandler, loginStepForm, mfaCookies)
	if mfaPrompt.Code != http.StatusOK || !strings.Contains(mfaPrompt.Body.String(), "Two-Factor Verification") {
		t.Fatalf("MFA-enabled user expected 200 MFA challenge HTML, got %d: %s", mfaPrompt.Code, mfaPrompt.Body.String())
	}
	mfaHTML := mfaPrompt.Body.String()
	mfaForm := url.Values{}
	mfaForm.Set("tx", extractHiddenInput(t, mfaHTML, "tx"))
	mfaForm.Set("csrf_token", extractHiddenInput(t, mfaHTML, "csrf_token"))
	mfaForm.Set("mfa_code", recCodes[0].(string))

	mfaRedir := doAuthorizeFormPost(t, h.publicHandler, mfaForm, mfaCookies)
	if mfaRedir.Code != http.StatusFound {
		t.Fatalf("valid MFA form submit expected 302, got %d: %s", mfaRedir.Code, mfaRedir.Body.String())
	}
	loc2, _ := url.Parse(mfaRedir.Header().Get("Location"))
	tokForm.Set("code", loc2.Query().Get("code"))
	tokRec2 := h.doPublicForm(t, "/v1/oauth/token", tokForm)
	if tokRec2.Code != http.StatusOK {
		t.Fatalf("MFA token exchange expected 200, got %d: %s", tokRec2.Code, tokRec2.Body.String())
	}
	idClaims2 := decodeIDTokenUnverified(t, decodeMap(t, tokRec2)["id_token"].(string))
	if len(idClaims2.AMR) != 2 || idClaims2.AMR[0] != "pwd" || idClaims2.AMR[1] != "mfa" {
		t.Fatalf("expected MFA browser authorize id_token amr=[pwd mfa], got %v", idClaims2.AMR)
	}
}
