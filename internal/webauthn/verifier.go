package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/org/identity-service/internal/identity"
)

const (
	AlgES256 int = -7
	AlgEdDSA int = -8
	AlgRS256 int = -257
)

var (
	ErrClonedAuthenticator = errors.New("webauthn sign counter regression (possible cloned authenticator)")
)

// StoredPublicKey captures the normalized public key parameters stored in webauthn_credentials.
type StoredPublicKey struct {
	Alg int    `json:"alg"`
	Kty int    `json:"kty"`
	Crv int    `json:"crv,omitempty"`
	X   string `json:"x,omitempty"` // base64url
	Y   string `json:"y,omitempty"` // base64url
	N   string `json:"n,omitempty"` // base64url
	E   string `json:"e,omitempty"` // base64url
}

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

type VerifiedRegistration struct {
	CredentialID   string
	PublicKeyJSON  []byte
	Algorithm      int
	SignCount      uint32
	AAGUID         string
	BackupEligible bool
	BackupState    bool
}

type VerifiedAssertion struct {
	NewSignCount uint32
}

// VerifyRegistration validates WebAuthn create clientDataJSON and authenticatorData/attestationObject,
// extracting the credential ID, COSE public key (ES256 / EdDSA / RS256), AAGUID, and initial sign count.
func VerifyRegistration(
	rpID string,
	allowedOrigins []string,
	expectedChallenge string,
	requireUV bool,
	clientDataJSONB64 string,
	attestationObjectB64 string,
) (VerifiedRegistration, error) {
	cdRaw, err := VerifyClientData(clientDataJSONB64, "webauthn.create", expectedChallenge, allowedOrigins)
	if err != nil {
		return VerifiedRegistration{}, err
	}
	_ = cdRaw

	attBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(attestationObjectB64))
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("%w: decode attestationObject: %v", identity.ErrValidation, err)
	}
	authData, err := extractAuthDataFromAttestationObject(attBytes)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("%w: parse attestationObject: %v", identity.ErrValidation, err)
	}
	if len(authData) < 55 {
		return VerifiedRegistration{}, fmt.Errorf("%w: authenticatorData too short", identity.ErrValidation)
	}
	if err := checkRPIDHashAndFlags(authData, rpID, requireUV); err != nil {
		return VerifiedRegistration{}, err
	}
	flags := authData[32]
	if flags&0x40 == 0 {
		return VerifiedRegistration{}, fmt.Errorf("%w: attested credential data bit (AT) not set", identity.ErrValidation)
	}

	signCount := binary.BigEndian.Uint32(authData[33:37])
	aaguid := base64.RawURLEncoding.EncodeToString(authData[37:53])
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen == 0 || len(authData) < 55+credIDLen+3 {
		return VerifiedRegistration{}, fmt.Errorf("%w: invalid credentialId length in authData", identity.ErrValidation)
	}
	credID := base64.RawURLEncoding.EncodeToString(authData[55 : 55+credIDLen])
	coseBytes := authData[55+credIDLen:]

	pubKey, err := parseCOSEPublicKey(coseBytes)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("%w: %v", identity.ErrValidation, err)
	}
	pubJSON, err := json.Marshal(pubKey)
	if err != nil {
		return VerifiedRegistration{}, err
	}

	return VerifiedRegistration{
		CredentialID:   credID,
		PublicKeyJSON:  pubJSON,
		Algorithm:      pubKey.Alg,
		SignCount:      signCount,
		AAGUID:         aaguid,
		BackupEligible: flags&0x08 != 0,
		BackupState:    flags&0x10 != 0,
	}, nil
}

// VerifyAssertion validates WebAuthn get clientDataJSON, authenticatorData, sign-counter monotonicity,
// and cryptographic assertion signature over (authData || sha256(clientDataJSON)).
func VerifyAssertion(
	rpID string,
	allowedOrigins []string,
	expectedChallenge string,
	requireUV bool,
	stored identity.WebAuthnCredential,
	clientDataJSONB64 string,
	authDataB64 string,
	signatureB64 string,
) (VerifiedAssertion, error) {
	cdRaw, err := VerifyClientData(clientDataJSONB64, "webauthn.get", expectedChallenge, allowedOrigins)
	if err != nil {
		return VerifiedAssertion{}, err
	}
	authData, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(authDataB64))
	if err != nil {
		return VerifiedAssertion{}, fmt.Errorf("%w: decode authenticatorData", identity.ErrInvalidCredentials)
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil || len(sig) == 0 {
		return VerifiedAssertion{}, fmt.Errorf("%w: decode signature", identity.ErrInvalidCredentials)
	}
	if err := checkRPIDHashAndFlags(authData, rpID, requireUV); err != nil {
		return VerifiedAssertion{}, err
	}

	newCount := binary.BigEndian.Uint32(authData[33:37])
	if (stored.SignCount > 0 || newCount > 0) && newCount <= stored.SignCount {
		return VerifiedAssertion{}, ErrClonedAuthenticator
	}

	var pub StoredPublicKey
	if err := json.Unmarshal(stored.PublicKeyJSON, &pub); err != nil {
		return VerifiedAssertion{}, fmt.Errorf("corrupt stored webauthn public key: %w", err)
	}

	cdHash := sha256.Sum256(cdRaw)
	signedPayload := make([]byte, 0, len(authData)+len(cdHash))
	signedPayload = append(signedPayload, authData...)
	signedPayload = append(signedPayload, cdHash[:]...)

	if err := verifySignature(pub, signedPayload, sig); err != nil {
		return VerifiedAssertion{}, identity.ErrInvalidCredentials
	}
	return VerifiedAssertion{NewSignCount: newCount}, nil
}

// VerifyClientData decodes WebAuthn clientDataJSON and enforces type, challenge, and origin allowlist.
func VerifyClientData(clientDataJSONB64, expectedType, expectedChallenge string, allowedOrigins []string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(clientDataJSONB64))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid clientDataJSON base64url", identity.ErrValidation)
	}
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return nil, fmt.Errorf("%w: malformed clientDataJSON", identity.ErrValidation)
	}
	if cd.Type != expectedType {
		return nil, fmt.Errorf("%w: clientData type mismatch", identity.ErrValidation)
	}
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(expectedChallenge)) != 1 {
		return nil, fmt.Errorf("%w: challenge mismatch", identity.ErrInvalidCredentials)
	}
	originOK := false
	for _, o := range allowedOrigins {
		if strings.EqualFold(strings.TrimSpace(o), strings.TrimSpace(cd.Origin)) {
			originOK = true
			break
		}
	}
	if !originOK {
		return nil, fmt.Errorf("%w: untrusted webauthn origin %q", identity.ErrValidation, cd.Origin)
	}
	return raw, nil
}

func checkRPIDHashAndFlags(authData []byte, rpID string, requireUV bool) error {
	if len(authData) < 37 {
		return fmt.Errorf("%w: authenticatorData shorter than 37 bytes", identity.ErrValidation)
	}
	expRP := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(authData[:32], expRP[:]) != 1 {
		return fmt.Errorf("%w: rpIdHash mismatch", identity.ErrInvalidCredentials)
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		return fmt.Errorf("%w: user presence flag (UP) required", identity.ErrInvalidCredentials)
	}
	if requireUV && flags&0x04 == 0 {
		return fmt.Errorf("%w: user verification flag (UV) required", identity.ErrInvalidCredentials)
	}
	return nil
}

func verifySignature(pub StoredPublicKey, payload, sig []byte) error {
	switch pub.Alg {
	case AlgES256:
		xb, err1 := base64.RawURLEncoding.DecodeString(pub.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(pub.Y)
		if err1 != nil || err2 != nil {
			return errors.New("invalid EC key coordinates")
		}
		key := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
		digest := sha256.Sum256(payload)
		if ecdsa.VerifyASN1(key, digest[:], sig) {
			return nil
		}
		if len(sig) == 64 {
			r := new(big.Int).SetBytes(sig[:32])
			s := new(big.Int).SetBytes(sig[32:])
			if ecdsa.Verify(key, digest[:], r, s) {
				return nil
			}
		}
		return errors.New("ecdsa signature verification failed")

	case AlgEdDSA:
		xb, err := base64.RawURLEncoding.DecodeString(pub.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return errors.New("invalid ed25519 public key")
		}
		if !ed25519.Verify(ed25519.PublicKey(xb), payload, sig) {
			return errors.New("ed25519 signature verification failed")
		}
		return nil

	case AlgRS256:
		nb, err1 := base64.RawURLEncoding.DecodeString(pub.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(pub.E)
		if err1 != nil || err2 != nil {
			return errors.New("invalid rsa public key")
		}
		key := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nb),
			E: int(new(big.Int).SetBytes(eb).Int64()),
		}
		digest := sha256.Sum256(payload)
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig)
	default:
		return fmt.Errorf("unsupported webauthn algorithm %d", pub.Alg)
	}
}
