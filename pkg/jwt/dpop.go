package jwt

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
)

var (
	ErrInvalidDPoP = errors.New("invalid or replayed dpop proof")
)

const dpopClockSkewSeconds = 60

// DPoPReplayChecker records consumed DPoP proof JTIs so proofs are strictly single-use.
type DPoPReplayChecker interface {
	ConsumeDPoPJTI(ctx context.Context, jti string, ttl time.Duration) bool
}

type DPoPProofClaims struct {
	JTI string `json:"jti"`
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	IAT int64  `json:"iat"`
	ATH string `json:"ath,omitempty"`
}

// DPoPProofResult carries the verified JWK thumbprint (jkt) and parsed proof claims.
type DPoPProofResult struct {
	JKT    string
	Claims DPoPProofClaims
}

var allowedDPoPAlgs = []jose.SignatureAlgorithm{
	jose.ES256,
	jose.ES384,
	jose.RS256,
	jose.PS256,
	jose.EdDSA,
}

// VerifyDPoPProof validates an RFC 9449 DPoP proof JWT (signature against embedded public jwk,
// typ=dpop+jwt, htm/htu match, iat window, single-use jti, and ath binding when accessToken is set).
func VerifyDPoPProof(
	ctx context.Context,
	rawProof string,
	expectedMethod string,
	expectedHTU string,
	expectedAccessToken string,
	replay DPoPReplayChecker,
) (DPoPProofResult, error) {
	rawProof = strings.TrimSpace(rawProof)
	if rawProof == "" {
		return DPoPProofResult{}, fmt.Errorf("%w: missing DPoP proof header", ErrInvalidDPoP)
	}
	parsed, err := josejwt.ParseSigned(rawProof, allowedDPoPAlgs)
	if err != nil || len(parsed.Headers) == 0 {
		return DPoPProofResult{}, fmt.Errorf("%w: malformed proof JWT", ErrInvalidDPoP)
	}
	hdr := parsed.Headers[0]
	typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string)
	if !strings.EqualFold(typ, "dpop+jwt") {
		return DPoPProofResult{}, fmt.Errorf("%w: header typ must be dpop+jwt", ErrInvalidDPoP)
	}
	if hdr.JSONWebKey == nil || !hdr.JSONWebKey.Valid() || !hdr.JSONWebKey.IsPublic() {
		return DPoPProofResult{}, fmt.Errorf("%w: embedded public jwk header is required", ErrInvalidDPoP)
	}

	var claims DPoPProofClaims
	if err := parsed.Claims(hdr.JSONWebKey.Key, &claims); err != nil {
		return DPoPProofResult{}, fmt.Errorf("%w: proof signature verification failed", ErrInvalidDPoP)
	}
	if strings.TrimSpace(claims.JTI) == "" || len(claims.JTI) > 256 {
		return DPoPProofResult{}, fmt.Errorf("%w: missing or oversized jti", ErrInvalidDPoP)
	}
	if !strings.EqualFold(strings.TrimSpace(claims.HTM), expectedMethod) {
		return DPoPProofResult{}, fmt.Errorf("%w: htm mismatch", ErrInvalidDPoP)
	}
	if expectedHTU != "" {
		normClaim, err1 := NormalizeHTU(claims.HTU)
		normExp, err2 := NormalizeHTU(expectedHTU)
		if err1 != nil || err2 != nil || normClaim != normExp {
			return DPoPProofResult{}, fmt.Errorf("%w: htu mismatch", ErrInvalidDPoP)
		}
	}

	now := time.Now().UTC().Unix()
	if claims.IAT < now-dpopClockSkewSeconds || claims.IAT > now+dpopClockSkewSeconds {
		return DPoPProofResult{}, fmt.Errorf("%w: iat outside acceptable clock window", ErrInvalidDPoP)
	}

	if expectedAccessToken != "" {
		sum := sha256.Sum256([]byte(expectedAccessToken))
		expectedATH := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(expectedATH)) != 1 {
			return DPoPProofResult{}, fmt.Errorf("%w: ath mismatch", ErrInvalidDPoP)
		}
	}

	thumb, err := hdr.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil || len(thumb) == 0 {
		return DPoPProofResult{}, fmt.Errorf("%w: compute jwk thumbprint", ErrInvalidDPoP)
	}
	jkt := base64.RawURLEncoding.EncodeToString(thumb)

	if replay != nil {
		if !replay.ConsumeDPoPJTI(ctx, jkt+":"+claims.JTI, 2*dpopClockSkewSeconds*time.Second) {
			return DPoPProofResult{}, fmt.Errorf("%w: dpop proof jti replayed", ErrInvalidDPoP)
		}
	}
	return DPoPProofResult{JKT: jkt, Claims: claims}, nil
}

// NormalizeHTU strips query parameters and fragments per RFC 9449 §4.2 and canonicalizes scheme/host case.
func NormalizeHTU(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid htu URL")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.EscapedPath(), nil
}

// ExpectedRequestHTU reconstructs the normalized HTTP target URI for an incoming request.
func ExpectedRequestHTU(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost"
	}
	return strings.ToLower(scheme) + "://" + strings.ToLower(host) + r.URL.EscapedPath()
}
