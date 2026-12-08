package jwt

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testKEKHex = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

func TestTokenService_SignVerifyAndRotate(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256"} {
		t.Run(alg, func(t *testing.T) {
			km, err := NewKeyManager(t.TempDir(), alg, time.Hour, testKEKHex)
			if err != nil {
				t.Fatalf("NewKeyManager: %v", err)
			}
			ts := NewTokenService("https://identity.internal", km)

			tok1, claims1, err := ts.IssueAccessToken("user-1", "crm-web", "sess-1", []string{"crm-api"}, "profile email", []string{"user"}, 5*time.Minute)
			if err != nil {
				t.Fatalf("IssueAccessToken: %v", err)
			}

			verified, err := ts.VerifyAccessToken(tok1, "crm-api")
			if err != nil {
				t.Fatalf("VerifyAccessToken: %v", err)
			}
			if verified.Subject != "user-1" || verified.JTI != claims1.JTI {
				t.Fatalf("unexpected claims: %+v", verified)
			}

			// Tampering test: alter payload segment
			parts := strings.Split(tok1, ".")
			if len(parts) != 3 {
				t.Fatalf("expected 3 JWT parts, got %d", len(parts))
			}
			tampered := parts[0] + "." + parts[1] + "A." + parts[2]
			if _, err := ts.VerifyAccessToken(tampered, "crm-api"); err == nil {
				t.Fatal("expected tampered JWT to fail verification")
			}

			// Audience mismatch test
			if _, err := ts.VerifyAccessToken(tok1, "erp-api"); !errors.Is(err, ErrInvalidAudience) {
				t.Fatalf("expected ErrInvalidAudience, got %v", err)
			}

			// Key rotation test: old token still verifies during grace period, new token uses new kid
			newMeta, err := km.RotateKey()
			if err != nil {
				t.Fatalf("RotateKey: %v", err)
			}
			if jwks := km.JWKS(); len(jwks.Keys) != 2 {
				t.Fatalf("expected 2 keys in JWKS (active + grace), got %d", len(jwks.Keys))
			}
			if _, err := ts.VerifyAccessToken(tok1, "crm-api"); err != nil {
				t.Fatalf("expected pre-rotation token to verify during grace period: %v", err)
			}

			tok2, _, err := ts.IssueAccessToken("user-1", "crm-web", "sess-1", []string{"crm-api"}, "profile", []string{"user"}, 5*time.Minute)
			if err != nil {
				t.Fatalf("IssueAccessToken after rotation: %v", err)
			}
			if _, err := ts.VerifyAccessToken(tok2, "crm-api"); err != nil {
				t.Fatalf("expected post-rotation token to verify: %v", err)
			}
			if newMeta.Status != KeyStatusActive {
				t.Fatalf("expected new rotated key to be active, got %s", newMeta.Status)
			}
		})
	}
}

func TestTokenService_Expiration(t *testing.T) {
	km, err := NewKeyManager("", "ES256", time.Hour, "")
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	ts := NewTokenService("https://identity.internal", km)
	tok, _, err := ts.IssueAccessToken("user-1", "crm-web", "sess-1", nil, "profile", nil, -2*time.Second)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	if _, err := ts.VerifyAccessToken(tok, ""); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
}

func TestKeyManager_EncryptedAtRestPersistence(t *testing.T) {
	dir := t.TempDir()
	km1, err := NewKeyManager(dir, "RS256", time.Hour, testKEKHex)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	kid, _, _, err := km1.ActiveSigningKey()
	if err != nil {
		t.Fatalf("ActiveSigningKey: %v", err)
	}

	// Verify encrypted file exists and does NOT contain plaintext PEM headers
	rawEnc, err := os.ReadFile(filepath.Join(dir, kid+".key.enc"))
	if err != nil {
		t.Fatalf("expected encrypted key file: %v", err)
	}
	if strings.Contains(string(rawEnc), "PRIVATE KEY") {
		t.Fatal("private key must not be stored in plaintext")
	}

	ts1 := NewTokenService("https://identity.internal", km1)
	tok, _, err := ts1.IssueAccessToken("user-1", "crm-web", "sess-1", nil, "openid", nil, 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}

	// Reload with correct KEK succeeds and verifies previous token
	km2, err := NewKeyManager(dir, "RS256", time.Hour, testKEKHex)
	if err != nil {
		t.Fatalf("reload KeyManager with valid KEK: %v", err)
	}
	ts2 := NewTokenService("https://identity.internal", km2)
	if _, err := ts2.VerifyAccessToken(tok, ""); err != nil {
		t.Fatalf("expected reloaded key manager to verify token: %v", err)
	}

	// Reload with wrong KEK fails closed
	wrongKEK := strings.Repeat("11", 32)
	if _, err := NewKeyManager(dir, "RS256", time.Hour, wrongKEK); err == nil {
		t.Fatal("expected wrong KEK to fail decryption")
	}
}

func TestKeyManager_RetireExpiredKeys(t *testing.T) {
	km, err := NewKeyManager(t.TempDir(), "ES256", 20*time.Millisecond, testKEKHex)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	if _, err := km.RotateKey(); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if len(km.JWKS().Keys) != 2 {
		t.Fatalf("expected 2 JWKS keys before expiry, got %d", len(km.JWKS().Keys))
	}

	time.Sleep(35 * time.Millisecond)
	if retired := km.RetireExpiredKeys(); retired != 1 {
		t.Fatalf("expected 1 retired key, got %d", retired)
	}
	if len(km.JWKS().Keys) != 1 {
		t.Fatalf("expected 1 active JWKS key after retirement, got %d", len(km.JWKS().Keys))
	}
}

func TestCompactPermissionsAndOverflowProtection(t *testing.T) {
	comp := CompactPermissions([]string{"billing:read", "billing:write", "billing:*", "analytics:read", "billing:read"})
	if len(comp) != 2 || comp[0] != "analytics:read" || comp[1] != "billing:*" {
		t.Fatalf("unexpected compacted permissions: %v", comp)
	}
	if super := CompactPermissions([]string{"billing:read", "*"}); len(super) != 1 || super[0] != "*" {
		t.Fatalf("expected [*] superuser collapse, got %v", super)
	}
	if !HasPermissionWithDeny([]string{"billing:*"}, []string{"billing:export"}, "billing:read") {
		t.Fatal("expected billing:read allowed")
	}
	if HasPermissionWithDeny([]string{"billing:*"}, []string{"billing:export"}, "billing:export") {
		t.Fatal("expected explicit deny to override billing:* wildcard")
	}

	km, err := NewKeyManager("", "RS256", time.Hour, "")
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	ts := NewTokenService("https://identity.internal", km)
	ts.SetMaxJWTPermissions(2)
	_, claims, err := ts.IssueAccessTokenWithFullAuthz(
		"user-1", "app-1", "sess-1", "user", nil, nil, "openid",
		[]string{"user", "editor"},
		[]string{"p1:read", "p2:read", "p3:read"},
		[]string{"p3:delete"},
		[]string{"g1"},
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("IssueAccessTokenWithFullAuthz: %v", err)
	}
	if !claims.PermissionsOmitted || len(claims.Permissions) != 0 || len(claims.Groups) != 0 {
		t.Fatalf("expected PermissionsOmitted=true when exceeding max perms, got %+v", claims)
	}
	if len(claims.DeniedPermissions) != 1 || claims.DeniedPermissions[0] != "p3:delete" {
		t.Fatalf("expected DeniedPermissions preserved on overflow, got %v", claims.DeniedPermissions)
	}
}

func TestIDToken_SigningATHashNonceAndScopeFiltering(t *testing.T) {
	km, err := NewKeyManager("", "RS256", time.Hour, "")
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	ts := NewTokenService("https://identity.internal", km)
	accTok := "sample.access.token"
	authTime := time.Now().UTC().Add(-2 * time.Minute)

	// OpenID-only (no email/profile scopes) must omit email and name claims
	idMinimal, _, err := ts.IssueIDToken(IDTokenInput{
		Subject:        "user-42",
		ClientID:       "spa-app",
		SessionID:      "sess-1",
		AuthTime:       authTime,
		Nonce:          "nonce-xyz-123",
		AccessToken:    accTok,
		AMR:            []string{"pwd", "mfa"},
		Email:          "alice@example.com",
		EmailVerified:  true,
		DisplayName:    "Alice",
		IncludeEmail:   false,
		IncludeProfile: false,
		TTL:            5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	claims, err := ts.VerifyIDToken(idMinimal, "spa-app", "nonce-xyz-123")
	if err != nil {
		t.Fatalf("VerifyIDToken: %v", err)
	}
	if claims.ATHash != ComputeATHash(accTok) || claims.AuthTime != authTime.Unix() {
		t.Fatalf("expected matching at_hash and auth_time, got %+v", claims)
	}
	if claims.Email != "" || claims.EmailVerified != nil || claims.Name != "" {
		t.Fatalf("unrequested email/profile claims leaked into id_token: %+v", claims)
	}
	if _, err := ts.VerifyIDToken(idMinimal, "other-app", "nonce-xyz-123"); !errors.Is(err, ErrInvalidAudience) {
		t.Fatalf("expected ErrInvalidAudience, got %v", err)
	}
	if _, err := ts.VerifyIDToken(idMinimal, "spa-app", "wrong-nonce"); err == nil {
		t.Fatal("expected nonce mismatch failure")
	}
}
