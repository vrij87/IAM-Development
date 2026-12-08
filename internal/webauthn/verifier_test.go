package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/org/identity-service/internal/identity"
)

// encodeCBORSimple encodes small deterministic CBOR values needed by WebAuthn unit tests.
func cborUint(major byte, n uint64) []byte {
	base := major << 5
	switch {
	case n < 24:
		return []byte{base | byte(n)}
	case n <= 0xff:
		return []byte{base | 24, byte(n)}
	case n <= 0xffff:
		var b [3]byte
		b[0] = base | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b[:]
	default:
		var b [5]byte
		b[0] = base | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b[:]
	}
}

func cborNegInt(v int64) []byte {
	return cborUint(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte {
	out := cborUint(2, uint64(len(b)))
	return append(out, b...)
}

func cborText(s string) []byte {
	out := cborUint(3, uint64(len(s)))
	return append(out, s...)
}

func BuildTestAttestationObject(rpID string, credID []byte, pub *ecdsa.PublicKey, signCount uint32) string {
	// Encode COSE EC2 P-256 map: {1:2, 3:-7, -1:1, -2:X, -3:Y}
	var cose bytes.Buffer
	cose.Write(cborUint(5, 5))
	cose.Write(cborUint(0, 1))
	cose.Write(cborUint(0, 2))
	cose.Write(cborUint(0, 3))
	cose.Write(cborNegInt(-7))
	cose.Write(cborNegInt(-1))
	cose.Write(cborUint(0, 1))
	cose.Write(cborNegInt(-2))
	cose.Write(cborBytes(pub.X.FillBytes(make([]byte, 32))))
	cose.Write(cborNegInt(-3))
	cose.Write(cborBytes(pub.Y.FillBytes(make([]byte, 32))))

	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(0x45) // UP (0x01) | UV (0x04) | AT (0x40)
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	authData.Write(make([]byte, 16)) // zero AAGUID
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(credID)))
	authData.Write(credID)
	authData.Write(cose.Bytes())

	// attestationObject map {"fmt": "none", "attStmt": {}, "authData": authData}
	var att bytes.Buffer
	att.Write(cborUint(5, 3))
	att.Write(cborText("fmt"))
	att.Write(cborText("none"))
	att.Write(cborText("attStmt"))
	att.Write(cborUint(5, 0))
	att.Write(cborText("authData"))
	att.Write(cborBytes(authData.Bytes()))
	return base64.RawURLEncoding.EncodeToString(att.Bytes())
}

func TestWebAuthn_RegistrationAssertionAndCloneDetection(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rpID := "identity.internal"
	origin := "https://identity.internal"
	credID := []byte("fido2-cred-id-0001")

	regChallenge := "reg-challenge-xyz"
	cdCreate, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": regChallenge,
		"origin":    origin,
	})
	cdCreateB64 := base64.RawURLEncoding.EncodeToString(cdCreate)
	attObjB64 := BuildTestAttestationObject(rpID, credID, &priv.PublicKey, 1)

	reg, err := VerifyRegistration(rpID, []string{origin}, regChallenge, true, cdCreateB64, attObjB64)
	if err != nil {
		t.Fatalf("VerifyRegistration: %v", err)
	}
	if reg.Algorithm != AlgES256 || reg.SignCount != 1 {
		t.Fatalf("unexpected verified registration: %+v", reg)
	}

	// Untrusted origin must be rejected
	if _, err := VerifyRegistration(rpID, []string{"https://other.example"}, regChallenge, true, cdCreateB64, attObjB64); err == nil {
		t.Fatal("expected origin mismatch rejection")
	}

	stored := identity.WebAuthnCredential{
		CredentialID:  reg.CredentialID,
		PublicKeyJSON: reg.PublicKeyJSON,
		Algorithm:     reg.Algorithm,
		SignCount:     reg.SignCount,
	}

	// Sign real assertion with incremented signCount = 2
	signAssertion := func(challenge string, count uint32) (cdB64, adB64, sigB64 string) {
		cd, _ := json.Marshal(map[string]string{
			"type":      "webauthn.get",
			"challenge": challenge,
			"origin":    origin,
		})
		var ad bytes.Buffer
		rpHash := sha256.Sum256([]byte(rpID))
		ad.Write(rpHash[:])
		ad.WriteByte(0x05) // UP | UV
		_ = binary.Write(&ad, binary.BigEndian, count)

		cdHash := sha256.Sum256(cd)
		payload := append(append([]byte(nil), ad.Bytes()...), cdHash[:]...)
		digest := sha256.Sum256(payload)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(cd),
			base64.RawURLEncoding.EncodeToString(ad.Bytes()),
			base64.RawURLEncoding.EncodeToString(sig)
	}

	cd2, ad2, sig2 := signAssertion("auth-challenge-1", 2)
	res, err := VerifyAssertion(rpID, []string{origin}, "auth-challenge-1", true, stored, cd2, ad2, sig2)
	if err != nil || res.NewSignCount != 2 {
		t.Fatalf("VerifyAssertion failed: %v, res=%+v", err, res)
	}
	stored.SignCount = res.NewSignCount

	// Clone / replay detection: signCount regression (<= 2) MUST return ErrClonedAuthenticator
	cdClone, adClone, sigClone := signAssertion("auth-challenge-2", 2)
	if _, err := VerifyAssertion(rpID, []string{origin}, "auth-challenge-2", true, stored, cdClone, adClone, sigClone); !errors.Is(err, ErrClonedAuthenticator) {
		t.Fatalf("expected ErrClonedAuthenticator on non-incrementing signCount, got %v", err)
	}
}
