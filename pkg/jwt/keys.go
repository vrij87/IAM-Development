package jwt

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

type KeyStatus string

const (
	KeyStatusActive  KeyStatus = "active"
	KeyStatusGrace   KeyStatus = "grace"
	KeyStatusRetired KeyStatus = "retired"
)

// KeyProvider abstracts asymmetric signing and verification key operations so local
// encrypted keystores can be swapped for HashiCorp Vault, AWS KMS, or HSM backends.
type KeyProvider interface {
	ActiveSigningKey() (kid string, alg jose.SignatureAlgorithm, signer crypto.Signer, err error)
	VerificationKey(kid string) (jose.JSONWebKey, bool)
	JWKS() jose.JSONWebKeySet
	ListMetadata() []SigningKeyMetadata
	RotateKey() (SigningKeyMetadata, error)
	RetireExpiredKeys() int
	SetSyncCallback(fn func(meta SigningKeyMetadata))
}

// SigningKeyMetadata describes the non-secret lifecycle metadata of a signing key.
type SigningKeyMetadata struct {
	KID       string          `json:"kid"`
	Algorithm string          `json:"algorithm"`
	Status    KeyStatus       `json:"status"`
	PublicJWK jose.JSONWebKey `json:"public_jwk"`
	CreatedAt time.Time       `json:"created_at"`
	RotatedAt *time.Time      `json:"rotated_at,omitempty"`
	ExpiresAt *time.Time      `json:"expires_at,omitempty"`
}

type encryptedKeyEnvelope struct {
	Version    int    `json:"version"`
	Cipher     string `json:"cipher"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type managedKey struct {
	meta       SigningKeyMetadata
	privateKey crypto.Signer
}

// KeyManager implements KeyProvider using local files with AES-256-GCM envelope encryption.
// Private keys remain outside PostgreSQL at all times.
type KeyManager struct {
	mu          sync.RWMutex
	keyDir      string
	algorithm   string
	gracePeriod time.Duration
	kek         []byte
	keys        map[string]*managedKey
	activeKID   string
	onSync      func(meta SigningKeyMetadata)
}

var _ KeyProvider = (*KeyManager)(nil)

// NewKeyManager loads AES-256-GCM encrypted keys from keyDir or generates an initial active key.
// kekHex must be a 64-char (32-byte) hex key whenever keyDir is non-empty.
func NewKeyManager(keyDir, algorithm string, gracePeriod time.Duration, kekHex string) (*KeyManager, error) {
	if algorithm != "RS256" && algorithm != "ES256" {
		return nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	var kek []byte
	if keyDir != "" {
		var err error
		kek, err = hex.DecodeString(kekHex)
		if err != nil || len(kek) != 32 {
			return nil, errors.New("key_encryption_key_hex must be a 32-byte hex key when key_dir is configured")
		}
		if err := os.MkdirAll(keyDir, 0o700); err != nil {
			return nil, fmt.Errorf("create key directory: %w", err)
		}
	}

	km := &KeyManager{
		keyDir:      keyDir,
		algorithm:   algorithm,
		gracePeriod: gracePeriod,
		kek:         kek,
		keys:        make(map[string]*managedKey),
	}

	if keyDir != "" {
		if err := km.loadFromDir(); err != nil {
			return nil, err
		}
	}

	if km.activeKID == "" {
		if _, err := km.RotateKey(); err != nil {
			return nil, fmt.Errorf("initialize active signing key: %w", err)
		}
	}

	return km, nil
}

// SetSyncCallback registers an optional callback invoked whenever key metadata is created or updated.
func (km *KeyManager) SetSyncCallback(fn func(meta SigningKeyMetadata)) {
	km.mu.Lock()
	km.onSync = fn
	var snapshot []SigningKeyMetadata
	for _, k := range km.keys {
		snapshot = append(snapshot, k.meta)
	}
	km.mu.Unlock()

	if fn != nil {
		for _, m := range snapshot {
			fn(m)
		}
	}
}

// ActiveSigningKey returns the current active private key, KID, and algorithm.
func (km *KeyManager) ActiveSigningKey() (kid string, alg jose.SignatureAlgorithm, signer crypto.Signer, err error) {
	km.mu.RLock()
	defer km.mu.RUnlock()

	k, ok := km.keys[km.activeKID]
	if !ok || k.meta.Status != KeyStatusActive {
		return "", "", nil, errors.New("no active signing key available")
	}
	return k.meta.KID, jose.SignatureAlgorithm(k.meta.Algorithm), k.privateKey, nil
}

// RotateKey generates a new active signing key and moves the previous active key into grace status.
func (km *KeyManager) RotateKey() (SigningKeyMetadata, error) {
	signer, err := generatePrivateKey(km.algorithm)
	if err != nil {
		return SigningKeyMetadata{}, err
	}

	now := time.Now().UTC()
	kid := fmt.Sprintf("key-%s", uuid.NewString()[:12])

	pubJWK := jose.JSONWebKey{
		Key:       signer.Public(),
		KeyID:     kid,
		Algorithm: km.algorithm,
		Use:       "sig",
	}

	newMeta := SigningKeyMetadata{
		KID:       kid,
		Algorithm: km.algorithm,
		Status:    KeyStatusActive,
		PublicJWK: pubJWK,
		CreatedAt: now,
	}

	km.mu.Lock()
	var updated []SigningKeyMetadata

	if prev, ok := km.keys[km.activeKID]; ok && prev.meta.Status == KeyStatusActive {
		exp := now.Add(km.gracePeriod)
		prev.meta.Status = KeyStatusGrace
		prev.meta.RotatedAt = &now
		prev.meta.ExpiresAt = &exp
		if err := km.persistKeyLocked(prev); err != nil {
			km.mu.Unlock()
			return SigningKeyMetadata{}, err
		}
		updated = append(updated, prev.meta)
	}

	mk := &managedKey{
		meta:       newMeta,
		privateKey: signer,
	}
	if err := km.persistKeyLocked(mk); err != nil {
		km.mu.Unlock()
		return SigningKeyMetadata{}, err
	}
	km.keys[kid] = mk
	km.activeKID = kid
	updated = append(updated, newMeta)
	cb := km.onSync
	km.mu.Unlock()

	if cb != nil {
		for _, m := range updated {
			cb(m)
		}
	}
	return newMeta, nil
}

// JWKS returns all active and non-expired grace public keys for token verification.
func (km *KeyManager) JWKS() jose.JSONWebKeySet {
	km.mu.RLock()
	defer km.mu.RUnlock()

	now := time.Now().UTC()
	var items []*managedKey
	for _, k := range km.keys {
		if k.meta.Status == KeyStatusActive {
			items = append(items, k)
			continue
		}
		if k.meta.Status == KeyStatusGrace && (k.meta.ExpiresAt == nil || k.meta.ExpiresAt.After(now)) {
			items = append(items, k)
		}
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].meta.CreatedAt.After(items[j].meta.CreatedAt)
	})

	jwks := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(items))}
	for _, k := range items {
		jwks.Keys = append(jwks.Keys, k.meta.PublicJWK)
	}
	return jwks
}

// ListMetadata returns metadata for all tracked keys (without private key material).
func (km *KeyManager) ListMetadata() []SigningKeyMetadata {
	km.mu.RLock()
	defer km.mu.RUnlock()

	out := make([]SigningKeyMetadata, 0, len(km.keys))
	for _, k := range km.keys {
		out = append(out, k.meta)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// VerificationKey looks up a non-retired public key by KID.
func (km *KeyManager) VerificationKey(kid string) (jose.JSONWebKey, bool) {
	km.mu.RLock()
	defer km.mu.RUnlock()

	k, ok := km.keys[kid]
	if !ok {
		return jose.JSONWebKey{}, false
	}
	if k.meta.Status == KeyStatusRetired {
		return jose.JSONWebKey{}, false
	}
	if k.meta.Status == KeyStatusGrace && k.meta.ExpiresAt != nil && !k.meta.ExpiresAt.After(time.Now().UTC()) {
		return jose.JSONWebKey{}, false
	}
	return k.meta.PublicJWK, true
}

// RetireExpiredKeys transitions expired grace keys to retired status and syncs metadata.
func (km *KeyManager) RetireExpiredKeys() int {
	km.mu.Lock()
	now := time.Now().UTC()
	var retired []SigningKeyMetadata
	for _, k := range km.keys {
		if k.meta.Status == KeyStatusGrace && k.meta.ExpiresAt != nil && !k.meta.ExpiresAt.After(now) {
			k.meta.Status = KeyStatusRetired
			_ = km.persistKeyLocked(k)
			retired = append(retired, k.meta)
		}
	}
	cb := km.onSync
	km.mu.Unlock()

	if cb != nil {
		for _, m := range retired {
			cb(m)
		}
	}
	return len(retired)
}

func (km *KeyManager) loadFromDir() error {
	entries, err := os.ReadDir(km.keyDir)
	if err != nil {
		return fmt.Errorf("read key dir: %w", err)
	}

	var latestActive *managedKey
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		metaBytes, err := os.ReadFile(filepath.Join(km.keyDir, e.Name()))
		if err != nil {
			return fmt.Errorf("read key metadata %s: %w", e.Name(), err)
		}
		var meta SigningKeyMetadata
		if err := json.Unmarshal(metaBytes, &meta); err != nil {
			return fmt.Errorf("parse key metadata %s: %w", e.Name(), err)
		}

		encPath := filepath.Join(km.keyDir, meta.KID+".key.enc")
		encBytes, err := os.ReadFile(encPath)
		if err != nil {
			return fmt.Errorf("read encrypted key %s: %w", encPath, err)
		}
		derBytes, err := decryptEnvelope(km.kek, meta.KID, encBytes)
		if err != nil {
			return fmt.Errorf("decrypt private key %s: %w", meta.KID, err)
		}
		signer, err := parsePKCS8PrivateKey(derBytes)
		if err != nil {
			return fmt.Errorf("parse decrypted key %s: %w", meta.KID, err)
		}

		meta.PublicJWK = jose.JSONWebKey{
			Key:       signer.Public(),
			KeyID:     meta.KID,
			Algorithm: meta.Algorithm,
			Use:       "sig",
		}

		mk := &managedKey{meta: meta, privateKey: signer}
		km.keys[meta.KID] = mk
		if meta.Status == KeyStatusActive && (latestActive == nil || meta.CreatedAt.After(latestActive.meta.CreatedAt)) {
			latestActive = mk
		}
	}

	if latestActive != nil {
		km.activeKID = latestActive.meta.KID
	}
	return nil
}

func (km *KeyManager) persistKeyLocked(mk *managedKey) error {
	if km.keyDir == "" {
		return nil
	}

	metaPath := filepath.Join(km.keyDir, mk.meta.KID+".json")
	encPath := filepath.Join(km.keyDir, mk.meta.KID+".key.enc")

	if _, err := os.Stat(encPath); errors.Is(err, os.ErrNotExist) {
		der, err := x509.MarshalPKCS8PrivateKey(mk.privateKey)
		if err != nil {
			return fmt.Errorf("marshal private key: %w", err)
		}
		envelope, err := encryptEnvelope(km.kek, mk.meta.KID, der)
		if err != nil {
			return fmt.Errorf("encrypt private key: %w", err)
		}
		if err := os.WriteFile(encPath, envelope, 0o600); err != nil {
			return fmt.Errorf("write encrypted key %s: %w", encPath, err)
		}
	}

	metaBytes, err := json.MarshalIndent(mk.meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal key metadata: %w", err)
	}
	if err := os.WriteFile(metaPath, metaBytes, 0o600); err != nil {
		return fmt.Errorf("write key metadata %s: %w", metaPath, err)
	}
	return nil
}

func encryptEnvelope(kek []byte, kid string, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(kid))
	env := encryptedKeyEnvelope{
		Version:    1,
		Cipher:     "AES-256-GCM",
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	return json.MarshalIndent(env, "", "  ")
}

func decryptEnvelope(kek []byte, kid string, raw []byte) ([]byte, error) {
	var env encryptedKeyEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Version != 1 || env.Cipher != "AES-256-GCM" {
		return nil, fmt.Errorf("unsupported envelope format v=%d cipher=%q", env.Version, env.Cipher)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce size")
	}
	return gcm.Open(nil, nonce, ct, []byte(kid))
}

func generatePrivateKey(alg string) (crypto.Signer, error) {
	switch alg {
	case "RS256":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func parsePKCS8PrivateKey(der []byte) (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("key does not implement crypto.Signer")
	}
	return signer, nil
}
