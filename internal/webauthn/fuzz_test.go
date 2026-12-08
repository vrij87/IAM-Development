package webauthn

import (
	"encoding/base64"
	"testing"

	"github.com/org/identity-service/internal/identity"
)

func FuzzWebAuthnCBORAndVerifier(f *testing.F) {
	// Minimal CBOR map / attestation / COSE seeds
	f.Add([]byte{0xa1, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x43, 0x01, 0x02, 0x03}, `{"type":"webauthn.create","challenge":"abc","origin":"https://example.com"}`)
	f.Add([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, `not-json`)
	f.Add([]byte{0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f}, `{}`)
	f.Add([]byte{}, "")

	stored := identity.WebAuthnCredential{
		PublicKeyJSON: []byte(`{"alg":-7,"kty":2,"crv":1,"x":"AAAA","y":"AAAA"}`),
	}

	f.Fuzz(func(t *testing.T, rawBytes []byte, rawClientData string) {
		_, _, _ = decodeCBOR(rawBytes, 0, 0)
		_, _ = extractAuthDataFromAttestationObject(rawBytes)
		_, _ = parseCOSEPublicKey(rawBytes)

		b64Bytes := base64.RawURLEncoding.EncodeToString(rawBytes)
		b64CD := base64.RawURLEncoding.EncodeToString([]byte(rawClientData))
		_, _ = VerifyRegistration("example.com", []string{"https://example.com"}, "abc", false, b64CD, b64Bytes)
		_, _ = VerifyAssertion(
			"example.com",
			[]string{"https://example.com"},
			"abc",
			false,
			stored,
			b64CD,
			b64Bytes,
			b64Bytes,
		)
	})
}
