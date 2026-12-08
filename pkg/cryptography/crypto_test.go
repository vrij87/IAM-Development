package cryptography

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPasswordHasher_HashAndVerify(t *testing.T) {
	h := NewPasswordHasher(Argon2Params{
		MemoryKiB:   32 * 1024,
		Iterations:  2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})

	encoded, err := h.Hash("CorrectHorseBatteryStaple!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	ok, err := h.Verify("CorrectHorseBatteryStaple!2026", encoded)
	if err != nil || !ok {
		t.Fatalf("expected valid password to verify, ok=%v err=%v", ok, err)
	}

	ok, err = h.Verify("WrongPassword!", encoded)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}
}

func TestPasswordHasher_BoundedConcurrency(t *testing.T) {
	h := NewPasswordHasher(Argon2Params{
		MemoryKiB:      64 * 1024,
		Iterations:     4,
		Parallelism:    1,
		SaltLength:     16,
		KeyLength:      32,
		MaxConcurrency: 1,
		AcquireTimeout: 10 * time.Millisecond,
	})

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.Hash("ConcurrencyTest!2026")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	busyCount := 0
	for err := range errs {
		if errors.Is(err, ErrHasherBusy) {
			busyCount++
		} else if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if busyCount == 0 {
		t.Fatal("expected at least one ErrHasherBusy under concurrency saturation")
	}
}

func TestTokenHasher_DomainSeparation(t *testing.T) {
	th, err := NewTokenHasher("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("NewTokenHasher: %v", err)
	}

	raw := "same-input-value"
	rtHash := th.HashRefreshToken(raw)
	csHash := th.HashClientSecret(raw)
	invHash := th.HashInviteToken(raw)
	if rtHash == csHash || rtHash == invHash || csHash == invHash {
		t.Fatal("expected domain-separated hashes to differ")
	}
	if !th.VerifyClientSecret(raw, csHash) {
		t.Fatal("expected VerifyClientSecret to succeed")
	}
	if th.VerifyClientSecret("wrong", csHash) {
		t.Fatal("expected VerifyClientSecret to fail for wrong secret")
	}
}

func TestGenerateOpaqueToken_Entropy(t *testing.T) {
	a, err := GenerateOpaqueToken(32)
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	b, err := GenerateOpaqueToken(32)
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	if a == b || len(a) < 43 {
		t.Fatalf("unexpected token outputs: %q %q", a, b)
	}
}

func TestVersionedEnvelopeCipher_Rotation(t *testing.T) {
	k1 := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	k2 := "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

	c1, err := NewVersionedEnvelopeCipher(1, k1, nil)
	if err != nil {
		t.Fatalf("NewVersionedEnvelopeCipher v1: %v", err)
	}
	ver, ct, err := c1.EncryptWithVersion("user-1:totp", "SECRETKEY123")
	if err != nil || ver != 1 {
		t.Fatalf("EncryptWithVersion v1 failed: ver=%d err=%v", ver, err)
	}

	// Rotated to v2 while retaining v1 in keyring
	c2, err := NewVersionedEnvelopeCipher(2, k2, map[int]string{1: k1})
	if err != nil {
		t.Fatalf("NewVersionedEnvelopeCipher v2: %v", err)
	}
	pt, err := c2.DecryptWithVersion(1, "user-1:totp", ct)
	if err != nil || pt != "SECRETKEY123" {
		t.Fatalf("DecryptWithVersion v1 via v2 keyring failed: pt=%q err=%v", pt, err)
	}

	ver2, ct2, err := c2.EncryptWithVersion("user-1:totp", "NEWSECRET456")
	if err != nil || ver2 != 2 {
		t.Fatalf("EncryptWithVersion v2 failed: ver=%d err=%v", ver2, err)
	}
	pt2, err := c2.DecryptWithVersion(2, "user-1:totp", ct2)
	if err != nil || pt2 != "NEWSECRET456" {
		t.Fatalf("DecryptWithVersion v2 failed: pt=%q err=%v", pt2, err)
	}

	// Wrong AAD must fail
	if _, err := c2.DecryptWithVersion(2, "user-2:totp", ct2); err == nil {
		t.Fatal("expected AAD mismatch to fail")
	}

	// Self-describing Encrypt / Decrypt across key rotation (PKCE state encryption)
	selfCT1, err := c1.Encrypt("google:user-1", "pkce-verifier-abc")
	if err != nil {
		t.Fatalf("Encrypt v1: %v", err)
	}
	if ptSelf, err := c2.Decrypt("google:user-1", selfCT1); err != nil || ptSelf != "pkce-verifier-abc" {
		t.Fatalf("self-describing Decrypt v1 via v2 keyring failed: pt=%q err=%v", ptSelf, err)
	}
}
