package jwt

import (
	"context"
	"testing"
	"time"
)

func FuzzVerifyAccessToken(f *testing.F) {
	km, err := NewKeyManager(f.TempDir(), "ES256", time.Hour, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
	if err != nil {
		f.Fatalf("NewKeyManager: %v", err)
	}
	ts := NewTokenService("https://identity.internal", km)
	validTok, _, err := ts.IssueAccessToken("user-1", "app-1", "sess-1", []string{"api-a"}, "openid", nil, time.Minute)
	if err != nil {
		f.Fatalf("IssueAccessToken: %v", err)
	}

	f.Add(validTok, "api-a")
	f.Add("", "api-a")
	f.Add("a.b.c", "")
	f.Add("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.", "api-a")

	f.Fuzz(func(t *testing.T, rawToken, audience string) {
		_, _ = ts.VerifyAccessToken(rawToken, audience)
	})
}

func FuzzVerifyDPoPProof(f *testing.F) {
	f.Add("", "POST", "https://identity.internal/v1/oauth/token", "")
	f.Add("header.payload.sig", "GET", "https://identity.internal/userinfo", "access-tok")
	f.Add("eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2In0.e30.c2ln", "POST", "https://identity.internal/v1/auth/step-up", "tok")

	f.Fuzz(func(t *testing.T, proof, method, htu, accessToken string) {
		_, _ = VerifyDPoPProof(context.Background(), proof, method, htu, accessToken, nil)
	})
}
