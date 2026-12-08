package httpapi_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/httpapi"
	"github.com/org/identity-service/internal/store/memory"
	"github.com/pquerna/otp/totp"
)

func signDPoPHeader(t *testing.T, priv *ecdsa.PrivateKey, jti, htm, htu, accessToken string) string {
	t.Helper()
	pubJWK := &jose.JSONWebKey{Key: &priv.PublicKey, Algorithm: string(jose.ES256), Use: "sig"}
	opts := (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", pubJWK)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, opts)
	if err != nil {
		t.Fatalf("DPoP NewSigner: %v", err)
	}
	var ath string
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		ath = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	raw, err := josejwt.Signed(signer).Claims(map[string]any{
		"jti": jti,
		"htm": htm,
		"htu": htu,
		"iat": time.Now().UTC().Unix(),
		"ath": ath,
	}).Serialize()
	if err != nil {
		t.Fatalf("DPoP Serialize: %v", err)
	}
	return raw
}

func doHostReq(t *testing.T, handler http.Handler, method, urlStr string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, urlStr, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.10:12345"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestAdvancedSecurity_DPoPPasskeysAndPATs(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Provision client requiring DPoP + user with billing:read permission
	cRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "dpop-sec-app",
		"name":                "DPoP App",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile", "billing:read"},
		"require_dpop":        true,
	}, bootstrap)
	if cRes.Code != http.StatusCreated {
		t.Fatalf("create dpop client failed %d: %s", cRes.Code, cRes.Body.String())
	}
	cSecret := decodeMap(t, cRes)["client_secret"].(string)

	h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "billing:read"}, bootstrap)
	h.doAdmin(t, "POST", "/v1/admin/roles", map[string]any{"name": "billing-reader", "permissions": []string{"billing:read"}}, bootstrap)

	uRes := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{
		"email": "fido.dpop@example.com", "password": "Strong!Passphrase99", "display_name": "Fido User",
	}, bootstrap)
	uid := decodeMap(t, uRes)["id"].(string)
	h.doAdmin(t, "POST", "/v1/admin/users/"+uid+"/roles", map[string]any{"role": "billing-reader"}, bootstrap)

	// 1. DPoP Enforcement & Proof-of-Possession Binding
	// Missing DPoP header must fail with 401
	noDPoP := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/login", map[string]any{
		"client_id": "dpop-sec-app", "client_secret": cSecret,
		"email": "fido.dpop@example.com", "password": "Strong!Passphrase99",
	}, nil)
	if noDPoP.Code != http.StatusUnauthorized {
		t.Fatalf("require_dpop client login without DPoP expected 401, got %d: %s", noDPoP.Code, noDPoP.Body.String())
	}

	dpopKeyA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dpopKeyB, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	loginProof := signDPoPHeader(t, dpopKeyA, "dpop-login-1", "POST", "https://identity.internal/v1/auth/login", "")
	okLogin := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/login", map[string]any{
		"client_id": "dpop-sec-app", "client_secret": cSecret,
		"email": "fido.dpop@example.com", "password": "Strong!Passphrase99", "scope": "openid profile billing:read",
	}, map[string]string{"DPoP": loginProof})
	if okLogin.Code != http.StatusOK {
		t.Fatalf("DPoP login expected 200, got %d: %s", okLogin.Code, okLogin.Body.String())
	}
	toks := decodeMap(t, okLogin)["tokens"].(map[string]any)
	if toks["token_type"] != "DPoP" {
		t.Fatalf("expected token_type=DPoP, got %v", toks["token_type"])
	}
	accTok := toks["access_token"].(string)
	refTok := toks["refresh_token"].(string)

	// Using DPoP-bound token as plain Bearer fails (401)
	if res := doHostReq(t, h.publicHandler, "GET", "https://identity.internal/userinfo", nil, map[string]string{
		"Authorization": "Bearer " + accTok,
	}); res.Code != http.StatusUnauthorized {
		t.Fatalf("DPoP token accepted via Bearer scheme (expected 401), got %d", res.Code)
	}

	// Using DPoP-bound token with WRONG DPoP key fails (401)
	wrongKeyProof := signDPoPHeader(t, dpopKeyB, "dpop-ui-wrong", "GET", "https://identity.internal/userinfo", accTok)
	if res := doHostReq(t, h.publicHandler, "GET", "https://identity.internal/userinfo", nil, map[string]string{
		"Authorization": "DPoP " + accTok, "DPoP": wrongKeyProof,
	}); res.Code != http.StatusUnauthorized {
		t.Fatalf("DPoP token accepted with mismatched key (expected 401), got %d", res.Code)
	}

	// Valid DPoP proof with matching key & ath succeeds, and replaying the same proof fails!
	validUIProof := signDPoPHeader(t, dpopKeyA, "dpop-ui-1", "GET", "https://identity.internal/userinfo", accTok)
	if res := doHostReq(t, h.publicHandler, "GET", "https://identity.internal/userinfo", nil, map[string]string{
		"Authorization": "DPoP " + accTok, "DPoP": validUIProof,
	}); res.Code != http.StatusOK {
		t.Fatalf("valid DPoP GET /userinfo expected 200, got %d: %s", res.Code, res.Body.String())
	}
	if replay := doHostReq(t, h.publicHandler, "GET", "https://identity.internal/userinfo", nil, map[string]string{
		"Authorization": "DPoP " + accTok, "DPoP": validUIProof,
	}); replay.Code != http.StatusUnauthorized {
		t.Fatalf("DPoP proof replay expected 401, got %d", replay.Code)
	}

	// DPoP-bound refresh token rejects refresh with wrong key, succeeds with matching key
	badRefProof := signDPoPHeader(t, dpopKeyB, "dpop-ref-bad", "POST", "https://identity.internal/v1/auth/refresh", "")
	if res := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/refresh", map[string]any{
		"client_id": "dpop-sec-app", "client_secret": cSecret, "refresh_token": refTok,
	}, map[string]string{"DPoP": badRefProof}); res.Code != http.StatusUnauthorized {
		t.Fatalf("refresh with mismatched DPoP key expected 401, got %d: %s", res.Code, res.Body.String())
	}
	goodRefProof := signDPoPHeader(t, dpopKeyA, "dpop-ref-good", "POST", "https://identity.internal/v1/auth/refresh", "")
	if res := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/refresh", map[string]any{
		"client_id": "dpop-sec-app", "client_secret": cSecret, "refresh_token": refTok,
	}, map[string]string{"DPoP": goodRefProof}); res.Code != http.StatusOK {
		t.Fatalf("refresh with matching DPoP key expected 200, got %d: %s", res.Code, res.Body.String())
	}

	// 2. Scoped, Expiring Service Tokens (PATs)
	createPAT := func(body map[string]any, jtiSuffix string) *httptest.ResponseRecorder {
		p := signDPoPHeader(t, dpopKeyA, "dpop-pat-"+jtiSuffix, "POST", "https://identity.internal/v1/users/me/tokens", accTok)
		return doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/users/me/tokens", body, map[string]string{
			"Authorization": "DPoP " + accTok, "DPoP": p,
		})
	}
	// Reject dangerous wildcard/admin scope or missing expiry
	if r := createPAT(map[string]any{"name": "bad-wild", "scopes": []string{"*"}, "expires_in_seconds": 3600}, "1"); r.Code != http.StatusBadRequest {
		t.Fatalf("PAT with * scope expected 400, got %d", r.Code)
	}
	if r := createPAT(map[string]any{"name": "bad-iam", "scopes": []string{"iam:users:read"}, "expires_in_seconds": 3600}, "2"); r.Code != http.StatusBadRequest {
		t.Fatalf("PAT with iam:* scope expected 400, got %d", r.Code)
	}
	if r := createPAT(map[string]any{"name": "no-exp", "scopes": []string{"billing:read"}}, "3"); r.Code != http.StatusBadRequest {
		t.Fatalf("never-expiring PAT expected 400, got %d", r.Code)
	}

	patRes := createPAT(map[string]any{"name": "ci-billing", "scopes": []string{"billing:read"}, "expires_in_seconds": 3600}, "4")
	if patRes.Code != http.StatusCreated {
		t.Fatalf("valid PAT creation expected 201, got %d: %s", patRes.Code, patRes.Body.String())
	}
	patData := decodeMap(t, patRes)
	patID := patData["token"].(map[string]any)["id"].(string)
	patSecret := patData["plaintext_token"].(string)
	patHdr := map[string]string{"Authorization": "Bearer " + patSecret}

	// PAT works for scoped /v1/authz/check, FORBIDDEN on /v1/users/me and /v1/admin/*
	chkRes := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{"permission": "billing:read", "enforce_scope": true}, patHdr)
	if chkRes.Code != http.StatusOK || decodeMap(t, chkRes)["allowed"] != true {
		t.Fatalf("PAT authz check expected allowed=true, got %d: %s", chkRes.Code, chkRes.Body.String())
	}
	if res := h.doPublic(t, "GET", "/v1/users/me", nil, patHdr); res.Code != http.StatusForbidden {
		t.Fatalf("PAT on /v1/users/me expected 403, got %d", res.Code)
	}
	if res := h.doAdmin(t, "GET", "/v1/admin/users", nil, patHdr); res.Code != http.StatusForbidden {
		t.Fatalf("PAT on /v1/admin/* MUST be 403, got %d: %s", res.Code, res.Body.String())
	}

	// Revoke PAT immediately -> returns 401
	delPATProof := signDPoPHeader(t, dpopKeyA, "dpop-pat-del", "DELETE", "https://identity.internal/v1/users/me/tokens/"+patID, accTok)
	if res := doHostReq(t, h.publicHandler, "DELETE", "https://identity.internal/v1/users/me/tokens/"+patID, nil, map[string]string{
		"Authorization": "DPoP " + accTok, "DPoP": delPATProof,
	}); res.Code != http.StatusOK {
		t.Fatalf("revoke PAT expected 200, got %d", res.Code)
	}
	if res := h.doPublic(t, "POST", "/v1/authz/check", map[string]any{"permission": "billing:read"}, patHdr); res.Code != http.StatusUnauthorized {
		t.Fatalf("revoked PAT expected 401, got %d", res.Code)
	}

	// 3. WebAuthn / Passkey (FIDO2) Registration, Login & SignCount Clone Detection
	regStartProof := signDPoPHeader(t, dpopKeyA, "dpop-wa-rs", "POST", "https://identity.internal/v1/auth/webauthn/register/start", accTok)
	waRegStart := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/webauthn/register/start", nil, map[string]string{
		"Authorization": "DPoP " + accTok, "DPoP": regStartProof,
	})
	if waRegStart.Code != http.StatusOK {
		t.Fatalf("webauthn register start expected 200, got %d: %s", waRegStart.Code, waRegStart.Body.String())
	}
	regCh := decodeMap(t, waRegStart)["challenge"].(string)

	fidoPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credIDBytes := []byte("passkey-test-device-1")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credIDBytes)
	cdCreate, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": regCh, "origin": "https://identity.internal"})
	attB64 := buildTestAttestationB64("identity.internal", credIDBytes, &fidoPriv.PublicKey, 1)

	regFinishProof := signDPoPHeader(t, dpopKeyA, "dpop-wa-rf", "POST", "https://identity.internal/v1/auth/webauthn/register/finish", accTok)
	waRegFin := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/webauthn/register/finish", map[string]any{
		"challenge":          regCh,
		"client_data_json":   base64.RawURLEncoding.EncodeToString(cdCreate),
		"attestation_object": attB64,
		"label":              "YubiKey Test",
	}, map[string]string{"Authorization": "DPoP " + accTok, "DPoP": regFinishProof})
	if waRegFin.Code != http.StatusCreated {
		t.Fatalf("webauthn register finish expected 201, got %d: %s", waRegFin.Code, waRegFin.Body.String())
	}

	// Passkey login with DPoP proof issues AMR=["webauthn","mfa"] and DPoP-bound token
	waLogStart := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/webauthn/login/start", map[string]any{
		"client_id": "dpop-sec-app", "email": "fido.dpop@example.com",
	}, nil)
	if waLogStart.Code != http.StatusOK {
		t.Fatalf("webauthn login start expected 200, got %d: %s", waLogStart.Code, waLogStart.Body.String())
	}
	authCh := decodeMap(t, waLogStart)["challenge"].(string)

	signWA := func(ch string, count uint32) (string, string, string) {
		cd, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": ch, "origin": "https://identity.internal"})
		var ad bytes.Buffer
		rpHash := sha256.Sum256([]byte("identity.internal"))
		ad.Write(rpHash[:])
		ad.WriteByte(0x05)
		_ = binary.Write(&ad, binary.BigEndian, count)
		cdH := sha256.Sum256(cd)
		msg := append(append([]byte(nil), ad.Bytes()...), cdH[:]...)
		digest := sha256.Sum256(msg)
		sig, _ := ecdsa.SignASN1(rand.Reader, fidoPriv, digest[:])
		return base64.RawURLEncoding.EncodeToString(cd), base64.RawURLEncoding.EncodeToString(ad.Bytes()), base64.RawURLEncoding.EncodeToString(sig)
	}
	cdGet, adGet, sigGet := signWA(authCh, 5)
	waLoginProof := signDPoPHeader(t, dpopKeyA, "dpop-wa-lf", "POST", "https://identity.internal/v1/auth/webauthn/login/finish", "")
	waLogFin := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/webauthn/login/finish", map[string]any{
		"client_id":          "dpop-sec-app",
		"client_secret":      cSecret,
		"challenge":          authCh,
		"credential_id":      credIDB64,
		"client_data_json":   cdGet,
		"authenticator_data": adGet,
		"signature":          sigGet,
	}, map[string]string{"DPoP": waLoginProof})
	if waLogFin.Code != http.StatusOK {
		t.Fatalf("webauthn login finish expected 200, got %d: %s", waLogFin.Code, waLogFin.Body.String())
	}
	waJWT := decodeMap(t, waLogFin)["tokens"].(map[string]any)["access_token"].(string)
	waClaims := decodeJWTClaimsUnverified(t, waJWT)
	if len(waClaims.AMR) < 2 || waClaims.AMR[0] != "webauthn" || waClaims.AMR[1] != "mfa" {
		t.Fatalf("expected AMR=[webauthn mfa], got %v", waClaims.AMR)
	}

	// Cloned authenticator attempt (signCount <= 5) MUST fail 401
	waLogStart2 := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/webauthn/login/start", map[string]any{
		"client_id": "dpop-sec-app", "email": "fido.dpop@example.com",
	}, nil)
	authCh2 := decodeMap(t, waLogStart2)["challenge"].(string)
	cdClone, adClone, sigClone := signWA(authCh2, 4)
	if res := doHostReq(t, h.publicHandler, "POST", "https://identity.internal/v1/auth/webauthn/login/finish", map[string]any{
		"client_id": "dpop-sec-app", "client_secret": cSecret, "challenge": authCh2, "credential_id": credIDB64,
		"client_data_json": cdClone, "authenticator_data": adClone, "signature": sigClone,
	}, map[string]string{"DPoP": signDPoPHeader(t, dpopKeyA, "dpop-wa-clone", "POST", "https://identity.internal/v1/auth/webauthn/login/finish", "")}); res.Code != http.StatusUnauthorized {
		t.Fatalf("cloned passkey signCount regression expected 401, got %d", res.Code)
	}
}

func TestAdvancedSecurity_AdminStepUpAndDualControl(t *testing.T) {
	sharedStore := memory.NewStore()
	h := newTestHarnessWithOptions(t, config.RegistrationAdminOnly, sharedStore, func(opts *httpapi.ServerOptions) {
		opts.RequireDualControl = true
		opts.AdminStepUpMaxAge = 5 * time.Minute
	})
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	cRes := h.doAdmin(t, "POST", "/v1/admin/clients", map[string]any{
		"client_id":           "sec-admin-cli",
		"name":                "Sec Admin Console",
		"client_type":         "confidential",
		"auth_method":         "client_secret_post",
		"allowed_grant_types": []string{"password"},
		"allowed_scopes":      []string{"openid"},
		"allowed_audiences":   []string{"iam-admin"},
	}, bootstrap)
	cSecret := decodeMap(t, cRes)["client_secret"].(string)

	createAdmin := func(email string) string {
		u := h.doAdmin(t, "POST", "/v1/admin/users", map[string]any{"email": email, "password": "Admin!DualPass99"}, bootstrap)
		id := decodeMap(t, u)["id"].(string)
		h.doAdmin(t, "POST", "/v1/admin/users/"+id+"/roles", map[string]any{"role": "org:admin"}, bootstrap)
		return id
	}
	createAdmin("alice.adm@example.com")
	createAdmin("bob.adm@example.com")

	login := func(email string) string {
		res := h.doPublic(t, "POST", "/v1/auth/login", map[string]any{
			"client_id": "sec-admin-cli", "client_secret": cSecret, "email": email, "password": "Admin!DualPass99",
		}, nil)
		return decodeMap(t, res)["tokens"].(map[string]any)["access_token"].(string)
	}
	aliceTok := login("alice.adm@example.com")
	bobTok := login("bob.adm@example.com")
	aliceHdr := map[string]string{"Authorization": "Bearer " + aliceTok}
	bobHdr := map[string]string{"Authorization": "Bearer " + bobTok}

	// 1. Alice WITHOUT MFA fails destructive POST /v1/admin/keys/rotate with 403 step_up_required
	if res := h.doAdmin(t, "POST", "/v1/admin/keys/rotate", nil, aliceHdr); res.Code != http.StatusForbidden || decodeMap(t, res)["error"] != "step_up_required" {
		t.Fatalf("non-MFA org:admin expected 403 step_up_required on key rotation, got %d: %s", res.Code, res.Body.String())
	}

	// Enroll TOTP and step-up via POST /v1/auth/step-up
	enr := h.doPublic(t, "POST", "/v1/auth/mfa/enroll", nil, aliceHdr)
	totpSec := decodeMap(t, enr)["secret"].(string)
	c1, _ := totp.GenerateCode(totpSec, time.Now().UTC())
	confRes := h.doPublic(t, "POST", "/v1/auth/mfa/confirm", map[string]any{"code": c1}, aliceHdr)
	if confRes.Code != http.StatusOK {
		t.Fatalf("mfa confirm expected 200, got %d", confRes.Code)
	}
	recCodes := decodeMap(t, confRes)["recovery_codes"].([]any)
	// Same 30s TOTP step replay must fail (401), valid single-use recovery code elevates session (200)
	if replayStep := h.doPublic(t, "POST", "/v1/auth/step-up", map[string]any{"mfa_code": c1}, aliceHdr); replayStep.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP step in step-up expected 401, got %d", replayStep.Code)
	}
	stepRes := h.doPublic(t, "POST", "/v1/auth/step-up", map[string]any{"mfa_code": recCodes[0].(string)}, aliceHdr)
	if stepRes.Code != http.StatusOK {
		t.Fatalf("step-up expected 200, got %d: %s", stepRes.Code, stepRes.Body.String())
	}
	aliceStepTok := decodeMap(t, stepRes)["access_token"].(string)
	aliceStepHdr := map[string]string{"Authorization": "Bearer " + aliceStepTok}

	// 2. Even with fresh MFA, RequireDualControl blocks key rotation without X-Admin-Approval-ID
	if res := h.doAdmin(t, "POST", "/v1/admin/keys/rotate", nil, aliceStepHdr); res.Code != http.StatusForbidden || decodeMap(t, res)["error"] != "dual_control_required" {
		t.Fatalf("expected 403 dual_control_required without approval ID, got %d: %s", res.Code, res.Body.String())
	}

	// Alice creates approval request
	appReq := h.doAdmin(t, "POST", "/v1/admin/approvals", map[string]any{
		"action": "key.rotate", "target_id": "global", "reason": "scheduled quarterly key rotation",
	}, aliceStepHdr)
	if appReq.Code != http.StatusCreated {
		t.Fatalf("create approval expected 201, got %d: %s", appReq.Code, appReq.Body.String())
	}
	appID := decodeMap(t, appReq)["id"].(string)

	// Self-approval MUST be blocked (403)
	if selfApp := h.doAdmin(t, "POST", "/v1/admin/approvals/"+appID+"/approve", nil, aliceStepHdr); selfApp.Code != http.StatusForbidden {
		t.Fatalf("self-approval expected 403, got %d: %s", selfApp.Code, selfApp.Body.String())
	}

	// Enroll & step-up second admin Bob as well so we can verify approver-execution blocking cleanly
	enrBob := h.doPublic(t, "POST", "/v1/auth/mfa/enroll", nil, bobHdr)
	bobTotpSec := decodeMap(t, enrBob)["secret"].(string)
	bc1, _ := totp.GenerateCode(bobTotpSec, time.Now().UTC())
	bobConf := h.doPublic(t, "POST", "/v1/auth/mfa/confirm", map[string]any{"code": bc1}, bobHdr)
	bobRecCodes := decodeMap(t, bobConf)["recovery_codes"].([]any)
	bobStepRes := h.doPublic(t, "POST", "/v1/auth/step-up", map[string]any{"mfa_code": bobRecCodes[0].(string)}, bobHdr)
	if bobStepRes.Code != http.StatusOK {
		t.Fatalf("bob step-up expected 200, got %d: %s", bobStepRes.Code, bobStepRes.Body.String())
	}
	bobStepTok := decodeMap(t, bobStepRes)["access_token"].(string)

	// Second admin Bob approves it -> 200
	if bobApp := h.doAdmin(t, "POST", "/v1/admin/approvals/"+appID+"/approve", nil, bobHdr); bobApp.Code != http.StatusOK {
		t.Fatalf("second admin approval expected 200, got %d: %s", bobApp.Code, bobApp.Body.String())
	}

	// Approver Bob CANNOT execute the action himself even with fresh MFA & the approval ID,
	// AND his rejected attempt MUST NOT consume Alice's valid approval!
	if bobExec := h.doAdmin(t, "POST", "/v1/admin/keys/rotate", nil, map[string]string{
		"Authorization":       "Bearer " + bobStepTok,
		"X-Admin-Approval-ID": appID,
	}); bobExec.Code != http.StatusForbidden {
		t.Fatalf("approver Bob executing own approval expected 403, got %d: %s", bobExec.Code, bobExec.Body.String())
	}

	// Distinct requester Alice executes the approved rotation -> 200
	if aliceExec := h.doAdmin(t, "POST", "/v1/admin/keys/rotate", nil, map[string]string{
		"Authorization":       "Bearer " + aliceStepTok,
		"X-Admin-Approval-ID": appID,
	}); aliceExec.Code != http.StatusOK {
		t.Fatalf("approved dual-control key rotation by Alice expected 200, got %d: %s", aliceExec.Code, aliceExec.Body.String())
	}

	// Single-use guarantee: reusing consumed approval ID fails with 403 dual_control_required
	if reuse := h.doAdmin(t, "POST", "/v1/admin/keys/rotate", nil, map[string]string{
		"Authorization":       "Bearer " + aliceStepTok,
		"X-Admin-Approval-ID": appID,
	}); reuse.Code != http.StatusForbidden {
		t.Fatalf("reusing consumed dual-control approval ID expected 403, got %d", reuse.Code)
	}
}

// buildTestAttestationB64 constructs a deterministic RFC 8812 COSE ES256 CBOR attestationObject for HTTP integration tests.
func buildTestAttestationB64(rpID string, credID []byte, pub *ecdsa.PublicKey, signCount uint32) string {
	cborUint := func(major byte, n uint64) []byte {
		base := major << 5
		if n < 24 {
			return []byte{base | byte(n)}
		}
		if n <= 0xff {
			return []byte{base | 24, byte(n)}
		}
		var b [3]byte
		b[0] = base | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b[:]
	}
	cborNeg := func(v int64) []byte { return cborUint(1, uint64(-1-v)) }
	cborB := func(d []byte) []byte { return append(cborUint(2, uint64(len(d))), d...) }
	cborT := func(s string) []byte { return append(cborUint(3, uint64(len(s))), s...) }

	var cose bytes.Buffer
	cose.Write(cborUint(5, 5))
	cose.Write(cborUint(0, 1))
	cose.Write(cborUint(0, 2))
	cose.Write(cborUint(0, 3))
	cose.Write(cborNeg(-7))
	cose.Write(cborNeg(-1))
	cose.Write(cborUint(0, 1))
	cose.Write(cborNeg(-2))
	cose.Write(cborB(pub.X.FillBytes(make([]byte, 32))))
	cose.Write(cborNeg(-3))
	cose.Write(cborB(pub.Y.FillBytes(make([]byte, 32))))

	rpHash := sha256.Sum256([]byte(rpID))
	var auth bytes.Buffer
	auth.Write(rpHash[:])
	auth.WriteByte(0x45)
	_ = binary.Write(&auth, binary.BigEndian, signCount)
	auth.Write(make([]byte, 16))
	_ = binary.Write(&auth, binary.BigEndian, uint16(len(credID)))
	auth.Write(credID)
	auth.Write(cose.Bytes())

	var att bytes.Buffer
	att.Write(cborUint(5, 3))
	att.Write(cborT("fmt"))
	att.Write(cborT("none"))
	att.Write(cborT("attStmt"))
	att.Write(cborUint(5, 0))
	att.Write(cborT("authData"))
	att.Write(cborB(auth.Bytes()))
	return base64.RawURLEncoding.EncodeToString(att.Bytes())
}
