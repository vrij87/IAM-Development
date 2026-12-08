package cryptography

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// MinOpaqueTokenBytes guarantees at least 256 bits of entropy.
	MinOpaqueTokenBytes = 32

	domainRefreshToken = "refresh-token:"
	domainClientSecret = "client-secret:"
	domainInviteToken  = "invite-token:"
	domainChallenge    = "auth-challenge:"
	domainRecoveryCode = "recovery-code:"
	domainPAT          = "pat-token:"
)

// GenerateOpaqueToken returns a URL-safe cryptographically random token with at least 256 bits of entropy.
func GenerateOpaqueToken(numBytes int) (string, error) {
	if numBytes < MinOpaqueTokenBytes {
		numBytes = MinOpaqueTokenBytes
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read crypto/rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// TokenHasher computes domain-separated keyed HMAC-SHA256 digests for refresh tokens and client secrets.
type TokenHasher struct {
	key []byte
}

// NewTokenHasher constructs a TokenHasher from a hex-encoded 32+ byte secret key.
func NewTokenHasher(hexKey string) (*TokenHasher, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("decode token hmac key: %w", err)
	}
	if len(key) < 32 {
		return nil, errors.New("token hmac key must be at least 32 bytes")
	}
	return &TokenHasher{key: key}, nil
}

// HashRefreshToken hashes a raw refresh token using the refresh-token domain separator.
func (t *TokenHasher) HashRefreshToken(rawToken string) string {
	return t.hashWithDomain(domainRefreshToken, rawToken)
}

// HashClientSecret hashes a raw client secret using the client-secret domain separator.
func (t *TokenHasher) HashClientSecret(rawSecret string) string {
	return t.hashWithDomain(domainClientSecret, rawSecret)
}

// HashInviteToken hashes a raw registration invite token using the invite-token domain separator.
func (t *TokenHasher) HashInviteToken(rawToken string) string {
	return t.hashWithDomain(domainInviteToken, rawToken)
}

// HashChallengeToken hashes an opaque challenge token (MFA, password reset, email verification, social state).
func (t *TokenHasher) HashChallengeToken(rawToken string) string {
	return t.hashWithDomain(domainChallenge, rawToken)
}

// HashRecoveryCode hashes a normalized one-time MFA recovery code.
func (t *TokenHasher) HashRecoveryCode(code string) string {
	return t.hashWithDomain(domainRecoveryCode, code)
}

// HashPersonalAccessToken hashes a raw Personal Access Token using a domain-separated HMAC-SHA256 key.
func (t *TokenHasher) HashPersonalAccessToken(rawToken string) string {
	return t.hashWithDomain(domainPAT, rawToken)
}

// VerifyClientSecret performs a constant-time check of a plaintext secret against a stored HMAC digest.
func (t *TokenHasher) VerifyClientSecret(rawSecret, storedHash string) bool {
	if rawSecret == "" || storedHash == "" {
		return false
	}
	candidate := t.HashClientSecret(rawSecret)
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(storedHash)) == 1
}

func (t *TokenHasher) hashWithDomain(domain, value string) string {
	mac := hmac.New(sha256.New, t.key)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}
