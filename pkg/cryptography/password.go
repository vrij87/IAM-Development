package cryptography

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

var (
	ErrInvalidPasswordHash = errors.New("invalid password hash format")
	ErrHasherBusy          = errors.New("password hashing capacity saturated; retry shortly")
)

// Argon2Params configures Argon2id key derivation and concurrency limits.
type Argon2Params struct {
	MemoryKiB      uint32
	Iterations     uint32
	Parallelism    uint8
	SaltLength     uint32
	KeyLength      uint32
	MaxConcurrency int
	AcquireTimeout time.Duration
}

// PasswordHasher hashes and verifies user passwords using Argon2id with a bounded semaphore
// to prevent CPU/RAM exhaustion DoS under concurrent login or registration floods.
type PasswordHasher struct {
	params  Argon2Params
	sem     chan struct{}
	timeout time.Duration
}

// NewPasswordHasher creates a PasswordHasher with the given Argon2id parameters and concurrency cap.
func NewPasswordHasher(params Argon2Params) *PasswordHasher {
	maxConc := params.MaxConcurrency
	if maxConc <= 0 {
		maxConc = 8
	}
	timeout := params.AcquireTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &PasswordHasher{
		params:  params,
		sem:     make(chan struct{}, maxConc),
		timeout: timeout,
	}
}

func (h *PasswordHasher) acquire(ctx context.Context) error {
	timer := time.NewTimer(h.timeout)
	defer timer.Stop()

	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrHasherBusy
	}
}

func (h *PasswordHasher) release() {
	<-h.sem
}

// Hash derives a PHC-formatted Argon2id hash with a fresh cryptographic salt.
func (h *PasswordHasher) Hash(password string) (string, error) {
	return h.HashContext(context.Background(), password)
}

// HashContext derives a PHC-formatted Argon2id hash bounded by the concurrency semaphore and ctx.
func (h *PasswordHasher) HashContext(ctx context.Context, password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()

	salt := make([]byte, h.params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, h.params.Iterations, h.params.MemoryKiB, h.params.Parallelism, h.params.KeyLength)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(key)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.params.MemoryKiB,
		h.params.Iterations,
		h.params.Parallelism,
		b64Salt,
		b64Key,
	), nil
}

// Verify checks a plaintext password against a stored PHC-formatted Argon2id hash.
func (h *PasswordHasher) Verify(password, encodedHash string) (bool, error) {
	return h.VerifyContext(context.Background(), password, encodedHash)
}

// VerifyContext checks a plaintext password bounded by the concurrency semaphore and ctx.
func (h *PasswordHasher) VerifyContext(ctx context.Context, password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidPasswordHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, ErrInvalidPasswordHash
	}

	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, ErrInvalidPasswordHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidPasswordHash
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, ErrInvalidPasswordHash
	}

	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	derived := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedHash)))
	h.release()

	return subtle.ConstantTimeCompare(derived, expectedHash) == 1, nil
}
