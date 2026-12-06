package keycutter

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"   // Thumbprint's hash, and SHA-256 for ES256
	_ "crypto/sha512" // SHA-384 and SHA-512, for ES384 and ES512
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

var b64url = base64.RawURLEncoding

// JWK gives a key's JWK (RFC 7517, with RFC 8037 for Ed25519 and X25519): only the members RFC 7638
// requires, plus "d" when private is true, and "kid" set to the RFC 7638 thumbprint. It leaves out
// "alg" and "use", which depend on what the key is for: callers merge() them in.
func JWK(keyPEM string, private bool) (map[string]string, error) {
	pub, priv, err := ParseKey(keyPEM)
	if err != nil {
		return nil, err
	}
	if private && priv == nil {
		return nil, errors.New("a private JWK needs a private key, not a public one")
	}
	jwk := map[string]string{}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		jwk["kty"], jwk["crv"], jwk["x"] = "OKP", "Ed25519", b64url.EncodeToString(k)
		if private {
			jwk["d"] = b64url.EncodeToString(priv.(ed25519.PrivateKey).Seed())
		}
	case *ecdh.PublicKey:
		if k.Curve() != ecdh.X25519() {
			return nil, errors.New("only X25519 ECDH keys are supported")
		}
		jwk["kty"], jwk["crv"], jwk["x"] = "OKP", "X25519", b64url.EncodeToString(k.Bytes())
		if private {
			jwk["d"] = b64url.EncodeToString(priv.(*ecdh.PrivateKey).Bytes())
		}
	case *ecdsa.PublicKey:
		// Bytes is the uncompressed point, 0x04 || X || Y, each padded to the field size.
		point, err := k.Bytes()
		if err != nil {
			return nil, err
		}
		size := (len(point) - 1) / 2
		jwk["kty"], jwk["crv"] = "EC", k.Curve.Params().Name
		jwk["x"] = b64url.EncodeToString(point[1 : 1+size])
		jwk["y"] = b64url.EncodeToString(point[1+size:])
		if private {
			d, err := priv.(*ecdsa.PrivateKey).Bytes()
			if err != nil {
				return nil, err
			}
			jwk["d"] = b64url.EncodeToString(d)
		}
	}
	jwk["kid"] = Thumbprint(jwk)
	return jwk, nil
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint of a JWK, base64url encoded: the hash of its required
// members, which json.Marshal writes in lexicographic order with no whitespace, as RFC 7638 asks.
func Thumbprint(jwk map[string]string) string {
	required := map[string]string{"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"]}
	if jwk["kty"] == "EC" {
		required["y"] = jwk["y"]
	}
	canonical, _ := json.Marshal(required)
	sum := sha256.Sum256(canonical)
	return b64url.EncodeToString(sum[:])
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ"`
}

// ecdsaAlgs is the JWS algorithm (RFC 7518 section 3.4) and hash for each ECDSA curve.
var ecdsaAlgs = map[string]struct {
	alg  string
	hash crypto.Hash
}{
	"P-256": {"ES256", crypto.SHA256},
	"P-384": {"ES384", crypto.SHA384},
	"P-521": {"ES512", crypto.SHA512},
}

// JWT signs claimsJSON, which must be a JSON object, as a compact JWS with the header
// {"alg":alg,"kid":kid,"typ":"JWT"}, leaving kid out when it is empty. alg follows the key: EdDSA for
// Ed25519, ES256, ES384 or ES512 for ECDSA on P-256, P-384 or P-521. Both are deterministic, Ed25519
// by design (RFC 8032) and ECDSA by deriving its nonce from the key and message (RFC 6979), so the
// same key and claims always give the same token.
func JWT(keyPEM, claimsJSON, kid string) (string, error) {
	_, priv, err := ParseKey(keyPEM)
	if err != nil {
		return "", err
	}
	var alg string
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		alg = "EdDSA"
	case *ecdsa.PrivateKey:
		a, ok := ecdsaAlgs[k.Curve.Params().Name]
		if !ok {
			return "", fmt.Errorf("unsupported ECDSA curve %s", k.Curve.Params().Name)
		}
		alg = a.alg
	default:
		return "", errors.New("needs an Ed25519 or ECDSA private key")
	}
	var claims map[string]any
	if err := json.Unmarshal([]byte(claimsJSON), &claims); err != nil || claims == nil {
		return "", fmt.Errorf("claims must be a JSON object: %v", err)
	}
	header, _ := json.Marshal(jwtHeader{Alg: alg, Kid: kid, Typ: "JWT"})
	// Compact the caller's JSON rather than re-marshalling it, so numbers keep their exact form.
	var payload bytes.Buffer
	if err := json.Compact(&payload, []byte(claimsJSON)); err != nil {
		return "", err
	}
	if key, ok := priv.(ed25519.PrivateKey); ok {
		return SignJWS(key, header, payload.Bytes()), nil
	}
	return SignJWSECDSA(priv.(*ecdsa.PrivateKey), header, payload.Bytes())
}

// SignJWS signs a compact EdDSA JWS of the given header and payload bytes.
func SignJWS(key ed25519.PrivateKey, header, payload []byte) string {
	input := b64url.EncodeToString(header) + "." + b64url.EncodeToString(payload)
	return input + "." + b64url.EncodeToString(ed25519.Sign(key, []byte(input)))
}

// SignJWSECDSA signs a compact ES256, ES384 or ES512 JWS of the given header and payload bytes, with
// RFC 6979's deterministic nonce. The signature is R || S, each padded to the curve's size (RFC 7518
// section 3.4), not the ASN.1 Go gives.
func SignJWSECDSA(key *ecdsa.PrivateKey, header, payload []byte) (string, error) {
	a, ok := ecdsaAlgs[key.Curve.Params().Name]
	if !ok {
		return "", fmt.Errorf("unsupported ECDSA curve %s", key.Curve.Params().Name)
	}
	input := b64url.EncodeToString(header) + "." + b64url.EncodeToString(payload)
	h := a.hash.New()
	h.Write([]byte(input))
	// A nil random source makes the signature deterministic (RFC 6979).
	der, err := key.Sign(nil, h.Sum(nil), a.hash)
	if err != nil {
		return "", err
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		return "", err
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*size)
	rs.R.FillBytes(sig[:size])
	rs.S.FillBytes(sig[size:])
	return input + "." + b64url.EncodeToString(sig), nil
}
