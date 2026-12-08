package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
)

type memReplayChecker struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (m *memReplayChecker) ConsumeDPoPJTI(_ context.Context, jti string, _ time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = make(map[string]bool)
	}
	if m.seen[jti] {
		return false
	}
	m.seen[jti] = true
	return true
}

func makeTestDPoPProof(t *testing.T, priv *ecdsa.PrivateKey, typ, jti, htm, htu string, iat int64, accessToken string) string {
	t.Helper()
	pubJWK := &jose.JSONWebKey{Key: &priv.PublicKey, Algorithm: string(jose.ES256), Use: "sig"}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("jwk", pubJWK)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, opts)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	var ath string
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		ath = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	raw, err := josejwt.Signed(signer).Claims(DPoPProofClaims{
		JTI: jti,
		HTM: htm,
		HTU: htu,
		IAT: iat,
		ATH: ath,
	}).Serialize()
	if err != nil {
		t.Fatalf("Serialize DPoP proof: %v", err)
	}
	return raw
}

func TestVerifyDPoPProof_SecurityChecksAndReplay(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	replay := &memReplayChecker{}
	now := time.Now().UTC().Unix()
	accTok := "header.payload.sig"

	valid := makeTestDPoPProof(t, priv, "dpop+jwt", "jti-1", "GET", "https://identity.internal/userinfo?foo=bar", now, accTok)
	res, err := VerifyDPoPProof(context.Background(), valid, "GET", "https://identity.internal/userinfo", accTok, replay)
	if err != nil {
		t.Fatalf("valid DPoP proof failed: %v", err)
	}
	if res.JKT == "" {
		t.Fatal("expected non-empty JWK thumbprint")
	}

	// Single-use JTI replay check
	if _, err := VerifyDPoPProof(context.Background(), valid, "GET", "https://identity.internal/userinfo", accTok, replay); !errors.Is(err, ErrInvalidDPoP) {
		t.Fatalf("expected ErrInvalidDPoP on JTI replay, got %v", err)
	}

	// Wrong htm / htu / ath / stale iat / wrong typ
	cases := []struct {
		name string
		raw  string
	}{
		{"wrong_typ", makeTestDPoPProof(t, priv, "JWT", "jti-2", "GET", "https://identity.internal/userinfo", now, accTok)},
		{"wrong_htm", makeTestDPoPProof(t, priv, "dpop+jwt", "jti-3", "POST", "https://identity.internal/userinfo", now, accTok)},
		{"wrong_htu", makeTestDPoPProof(t, priv, "dpop+jwt", "jti-4", "GET", "https://identity.internal/other", now, accTok)},
		{"stale_iat", makeTestDPoPProof(t, priv, "dpop+jwt", "jti-5", "GET", "https://identity.internal/userinfo", now-180, accTok)},
		{"wrong_ath", makeTestDPoPProof(t, priv, "dpop+jwt", "jti-6", "GET", "https://identity.internal/userinfo", now, "different.token")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyDPoPProof(context.Background(), tc.raw, "GET", "https://identity.internal/userinfo", accTok, replay); !errors.Is(err, ErrInvalidDPoP) {
				t.Fatalf("%s: expected ErrInvalidDPoP, got %v", tc.name, err)
			}
		})
	}
}
