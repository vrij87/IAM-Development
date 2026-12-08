package cryptography

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// EnvelopeCipher performs AES-256-GCM authenticated encryption with key-version tracking
// so MFA secrets and PKCE verifiers can rotate KEKs cleanly with zero downtime.
type EnvelopeCipher struct {
	activeVersion int
	ciphers       map[int]cipher.AEAD
}

// NewEnvelopeCipher builds a single-key version-1 EnvelopeCipher from a 32-byte hex AES-256 key.
func NewEnvelopeCipher(hexKey string) (*EnvelopeCipher, error) {
	return NewVersionedEnvelopeCipher(1, hexKey, nil)
}

// NewVersionedEnvelopeCipher constructs an EnvelopeCipher keyring supporting key_version rotation.
func NewVersionedEnvelopeCipher(activeVersion int, activeHex string, previous map[int]string) (*EnvelopeCipher, error) {
	if activeVersion <= 0 {
		return nil, errors.New("active key version must be positive")
	}
	ciphers := make(map[int]cipher.AEAD, len(previous)+1)
	for ver, hk := range previous {
		if ver <= 0 {
			return nil, fmt.Errorf("invalid previous key version %d", ver)
		}
		aead, err := newGCM(hk)
		if err != nil {
			return nil, fmt.Errorf("previous key v%d: %w", ver, err)
		}
		ciphers[ver] = aead
	}
	activeAEAD, err := newGCM(activeHex)
	if err != nil {
		return nil, err
	}
	ciphers[activeVersion] = activeAEAD
	return &EnvelopeCipher{
		activeVersion: activeVersion,
		ciphers:       ciphers,
	}, nil
}

func newGCM(hexKey string) (cipher.AEAD, error) {
	key, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil || len(key) != 32 {
		return nil, errors.New("envelope encryption key must be 32-byte valid hex")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm: %w", err)
	}
	return gcm, nil
}

// ActiveVersion returns the key version used for newly encrypted ciphertexts.
func (c *EnvelopeCipher) ActiveVersion() int {
	return c.activeVersion
}

// Encrypt encrypts plaintext using the active key version and embeds the key version tag (kv<N>:...).
func (c *EnvelopeCipher) Encrypt(aad, plaintext string) (string, error) {
	ver, encoded, err := c.EncryptWithVersion(aad, plaintext)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("kv%d:%s", ver, encoded), nil
}

// EncryptWithVersion encrypts plaintext with the active key version and returns both version and ciphertext.
func (c *EnvelopeCipher) EncryptWithVersion(aad, plaintext string) (int, string, error) {
	aead, ok := c.ciphers[c.activeVersion]
	if !ok {
		return 0, "", errors.New("active envelope key unavailable")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return 0, "", fmt.Errorf("nonce: %w", err)
	}
	ct := aead.Seal(nil, nonce, []byte(plaintext), []byte(aad))
	return c.activeVersion, "v1:" + base64.RawStdEncoding.EncodeToString(nonce) + ":" + base64.RawStdEncoding.EncodeToString(ct), nil
}

// Decrypt decrypts self-describing (kv<N>:v1:...) or legacy (v1:...) ciphertexts.
func (c *EnvelopeCipher) Decrypt(aad, encoded string) (string, error) {
	if strings.HasPrefix(encoded, "kv") {
		if idx := strings.IndexByte(encoded, ':'); idx > 2 {
			if ver, err := strconv.Atoi(encoded[2:idx]); err == nil && ver > 0 {
				return c.DecryptWithVersion(ver, aad, encoded[idx+1:])
			}
		}
	}
	return c.DecryptWithVersion(c.activeVersion, aad, encoded)
}

// DecryptWithVersion authenticates aad and decrypts a ciphertext encrypted under keyVersion.
func (c *EnvelopeCipher) DecryptWithVersion(keyVersion int, aad, encoded string) (string, error) {
	if keyVersion <= 0 {
		keyVersion = 1
	}
	aead, ok := c.ciphers[keyVersion]
	if !ok {
		return "", fmt.Errorf("unknown envelope key version %d", keyVersion)
	}
	parts := strings.Split(encoded, ":")
	if len(parts) != 3 || parts[0] != "v1" {
		return "", errors.New("invalid encrypted secret format")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(parts[1])
	if err != nil || len(nonce) != aead.NonceSize() {
		return "", errors.New("invalid encrypted secret nonce")
	}
	ct, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("invalid encrypted secret ciphertext")
	}
	pt, err := aead.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return "", errors.New("decryption failed")
	}
	return string(pt), nil
}
