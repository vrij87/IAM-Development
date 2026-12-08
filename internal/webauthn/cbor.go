package webauthn

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Minimal, bounded-recursion RFC 8949 CBOR decoder for WebAuthn attestationObject and COSE public keys.

func extractAuthDataFromAttestationObject(attBytes []byte) ([]byte, error) {
	val, _, err := decodeCBOR(attBytes, 0, 0)
	if err != nil {
		return nil, err
	}
	top, ok := val.(map[any]any)
	if !ok {
		return nil, errors.New("attestationObject must be a CBOR map")
	}
	rawAuth, ok := top["authData"].([]byte)
	if !ok || len(rawAuth) == 0 {
		return nil, errors.New("attestationObject missing authData byte string")
	}
	return rawAuth, nil
}

func parseCOSEPublicKey(coseBytes []byte) (StoredPublicKey, error) {
	val, _, err := decodeCBOR(coseBytes, 0, 0)
	if err != nil {
		return StoredPublicKey{}, fmt.Errorf("decode COSE key: %w", err)
	}
	m, ok := val.(map[any]any)
	if !ok {
		return StoredPublicKey{}, errors.New("COSE key must be a CBOR map")
	}
	kty, ok1 := asInt(m[int64(1)])
	alg, ok2 := asInt(m[int64(3)])
	if !ok1 || !ok2 {
		return StoredPublicKey{}, errors.New("COSE key missing kty or alg")
	}
	switch alg {
	case AlgES256:
		if kty != 2 {
			return StoredPublicKey{}, errors.New("ES256 COSE key must have kty=2 (EC2)")
		}
		crv, _ := asInt(m[int64(-1)])
		x, okX := m[int64(-2)].([]byte)
		y, okY := m[int64(-3)].([]byte)
		if crv != 1 || !okX || !okY || len(x) == 0 || len(y) == 0 {
			return StoredPublicKey{}, errors.New("ES256 COSE key must specify P-256 curve and x/y coordinates")
		}
		return StoredPublicKey{
			Alg: alg, Kty: kty, Crv: crv,
			X: base64.RawURLEncoding.EncodeToString(x),
			Y: base64.RawURLEncoding.EncodeToString(y),
		}, nil

	case AlgEdDSA:
		if kty != 1 {
			return StoredPublicKey{}, errors.New("EdDSA COSE key must have kty=1 (OKP)")
		}
		crv, _ := asInt(m[int64(-1)])
		x, okX := m[int64(-2)].([]byte)
		if crv != 6 || !okX || len(x) != 32 {
			return StoredPublicKey{}, errors.New("EdDSA COSE key must specify Ed25519 (crv=6) and 32-byte public key")
		}
		return StoredPublicKey{
			Alg: alg, Kty: kty, Crv: crv,
			X: base64.RawURLEncoding.EncodeToString(x),
		}, nil

	case AlgRS256:
		if kty != 3 {
			return StoredPublicKey{}, errors.New("RS256 COSE key must have kty=3 (RSA)")
		}
		n, okN := m[int64(-1)].([]byte)
		e, okE := m[int64(-2)].([]byte)
		if !okN || !okE || len(n) < 256 || len(e) == 0 {
			return StoredPublicKey{}, errors.New("RS256 COSE key requires >= 2048-bit modulus and exponent")
		}
		return StoredPublicKey{
			Alg: alg, Kty: kty,
			N: base64.RawURLEncoding.EncodeToString(n),
			E: base64.RawURLEncoding.EncodeToString(e),
		}, nil

	default:
		return StoredPublicKey{}, fmt.Errorf("unsupported COSE algorithm %d", alg)
	}
}

func asInt(v any) (int, bool) {
	switch t := v.(type) {
	case int64:
		if t < math.MinInt32 || t > math.MaxInt32 {
			return 0, false
		}
		return int(t), true
	case uint64:
		if t > math.MaxInt32 {
			return 0, false
		}
		return int(t), true
	default:
		return 0, false
	}
}

const maxCBORDepth = 8

func decodeCBOR(data []byte, pos, depth int) (any, int, error) {
	if depth > maxCBORDepth {
		return nil, pos, errors.New("CBOR nesting limit exceeded")
	}
	if pos >= len(data) {
		return nil, pos, errors.New("unexpected end of CBOR input")
	}
	initial := data[pos]
	major := initial >> 5
	ai := initial & 0x1f
	pos++

	arg, pos, err := readCBORArg(data, pos, ai)
	if err != nil {
		return nil, pos, err
	}

	switch major {
	case 0: // unsigned integer
		return arg, pos, nil
	case 1: // negative integer (-1 - arg)
		if arg > math.MaxInt64 {
			return nil, pos, errors.New("CBOR negative int overflow")
		}
		return int64(-1) - int64(arg), pos, nil
	case 2: // byte string
		n := int(arg)
		if uint64(n) != arg || n < 0 || pos+n > len(data) {
			return nil, pos, errors.New("CBOR byte string out of bounds")
		}
		out := make([]byte, n)
		copy(out, data[pos:pos+n])
		return out, pos + n, nil
	case 3: // text string
		n := int(arg)
		if uint64(n) != arg || n < 0 || pos+n > len(data) {
			return nil, pos, errors.New("CBOR text string out of bounds")
		}
		return string(data[pos : pos+n]), pos + n, nil
	case 4: // array
		n := int(arg)
		if uint64(n) != arg || n < 0 || n > 1024 {
			return nil, pos, errors.New("CBOR array size invalid")
		}
		arr := make([]any, n)
		for i := 0; i < n; i++ {
			var elem any
			elem, pos, err = decodeCBOR(data, pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			arr[i] = elem
		}
		return arr, pos, nil
	case 5: // map
		n := int(arg)
		if uint64(n) != arg || n < 0 || n > 1024 {
			return nil, pos, errors.New("CBOR map size invalid")
		}
		mp := make(map[any]any, n)
		for i := 0; i < n; i++ {
			var k, v any
			k, pos, err = decodeCBOR(data, pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			v, pos, err = decodeCBOR(data, pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			switch kt := k.(type) {
			case uint64:
				if kt <= math.MaxInt64 {
					k = int64(kt)
				}
			case int64, string, bool, nil:
			default:
				return nil, pos, errors.New("unsupported CBOR map key type")
			}
			mp[k] = v
		}
		return mp, pos, nil
	case 7: // simple/float
		switch ai {
		case 20:
			return false, pos, nil
		case 21:
			return true, pos, nil
		case 22, 23:
			return nil, pos, nil
		default:
			return arg, pos, nil
		}
	default:
		return nil, pos, fmt.Errorf("unsupported CBOR major type %d", major)
	}
}

func readCBORArg(data []byte, pos int, ai byte) (uint64, int, error) {
	switch {
	case ai < 24:
		return uint64(ai), pos, nil
	case ai == 24:
		if pos+1 > len(data) {
			return 0, pos, errors.New("truncated 1-byte CBOR arg")
		}
		return uint64(data[pos]), pos + 1, nil
	case ai == 25:
		if pos+2 > len(data) {
			return 0, pos, errors.New("truncated 2-byte CBOR arg")
		}
		return uint64(binary.BigEndian.Uint16(data[pos : pos+2])), pos + 2, nil
	case ai == 26:
		if pos+4 > len(data) {
			return 0, pos, errors.New("truncated 4-byte CBOR arg")
		}
		return uint64(binary.BigEndian.Uint32(data[pos : pos+4])), pos + 4, nil
	case ai == 27:
		if pos+8 > len(data) {
			return 0, pos, errors.New("truncated 8-byte CBOR arg")
		}
		return binary.BigEndian.Uint64(data[pos : pos+8]), pos + 8, nil
	default:
		return 0, pos, errors.New("unsupported indefinite or reserved CBOR length")
	}
}
