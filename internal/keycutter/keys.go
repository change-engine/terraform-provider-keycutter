// Package keycutter holds the crypto behind the provider's functions. Every function here is
// deterministic: randomness comes in as an argument (random_bytes in HCL), so the same inputs give
// the same output on every plan.
package keycutter

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// DecodeSeed decodes standard base64, as random_bytes' base64 attribute gives it, and checks its length.
func DecodeSeed(b64 string, size int) ([]byte, error) {
	seed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("not standard base64: %w", err)
	}
	if len(seed) != size {
		return nil, fmt.Errorf("must be %d bytes, got %d", size, len(seed))
	}
	return seed, nil
}

// SeedSizes is how many random bytes each key type takes: Ed25519's RFC 8032 seed, X25519's RFC 7748
// scalar, P-384's private scalar, which is 48 bytes, and ML-DSA-87's FIPS 204 seed, which is 32 and
// which every value makes a key from, so it needs no check at all.
//
// Another ECDSA curve is not just a line here. Taking the raw bytes as the scalar and refusing the
// ones at or above the curve's order costs nothing only because P-384's order is within 2^190 of
// 2^384. P-256 would refuse about one seed in 2^32, and P-521, whose order needs 521 of the 528
// bits in 66 bytes, would refuse about 99 in 100. Either needs a different construction.
var SeedSizes = map[string]int{"ed25519": 32, "x25519": 32, "p384": 48, "mldsa87": 32}

// PrivateKeyPEM turns a seed into a PKCS#8 "PRIVATE KEY" PEM. keyType is "ed25519", "x25519",
// "p384" or "mldsa87", and the seed SeedSizes[keyType] bytes.
func PrivateKeyPEM(keyType, seedB64 string) (string, error) {
	size, known := SeedSizes[keyType]
	if !known {
		return "", fmt.Errorf("type must be \"ed25519\", \"x25519\", \"p384\" or \"mldsa87\", got %q", keyType)
	}
	seed, err := DecodeSeed(seedB64, size)
	if err != nil {
		return "", err
	}
	var key any
	switch keyType {
	case "ed25519":
		key = ed25519.NewKeyFromSeed(seed)
	case "x25519":
		key, err = ecdh.X25519().NewPrivateKey(seed)
		if err != nil {
			return "", err
		}
	case "p384":
		// The bytes are the private scalar, which must be below the curve's order: all but about
		// one in 2^194 random values are.
		key, err = ecdsa.ParseRawPrivateKey(elliptic.P384(), seed)
		if err != nil {
			return "", err
		}
	case "mldsa87":
		// FIPS 204 expands the seed into the key, so every 32-byte value is one.
		key, err = mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return "", err
		}
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// PublicKeyPEM gives the SubjectPublicKeyInfo "PUBLIC KEY" PEM of a private or public key PEM.
func PublicKeyPEM(keyPEM string) (string, error) {
	pub, _, err := ParseKey(keyPEM)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// X25519PublicKey gives the raw public key, in standard base64, of a raw 32-byte X25519 secret key
// in standard base64: the encoding libsodium's crypto_box and the sodium_key_pair resource use.
func X25519PublicKey(secretB64 string) (string, error) {
	seed, err := DecodeSeed(secretB64, 32)
	if err != nil {
		return "", err
	}
	key, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// ParseKey reads one PEM block: PKCS#8 "PRIVATE KEY", SEC 1 "EC PRIVATE KEY" (tls_private_key's
// private_key_pem for ECDSA) or "PUBLIC KEY". It returns the public key, and the private key when
// there is one. ECDSA and ML-DSA keys come back as their crypto/ecdsa and crypto/mldsa types;
// Ed25519 and X25519 as ed25519.PublicKey/PrivateKey and *ecdh.PublicKey/PrivateKey.
func ParseKey(keyPEM string) (pub crypto.PublicKey, priv crypto.PrivateKey, err error) {
	block, rest := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, nil, errors.New("no PEM block found")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, nil, errors.New("more than one PEM block")
	}
	switch block.Type {
	case "PRIVATE KEY":
		priv, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		priv, err = x509.ParseECPrivateKey(block.Bytes)
	case "PUBLIC KEY":
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
	default:
		return nil, nil, fmt.Errorf("unsupported PEM block %q", block.Type)
	}
	if err != nil {
		return nil, nil, err
	}
	if priv != nil {
		switch k := priv.(type) {
		case ed25519.PrivateKey:
			pub = k.Public()
		case *ecdh.PrivateKey:
			pub = k.PublicKey()
		case *ecdsa.PrivateKey:
			pub = &k.PublicKey
		case *mldsa.PrivateKey:
			pub = k.Public()
		default:
			return nil, nil, fmt.Errorf("unsupported private key type %T", priv)
		}
	}
	switch pub.(type) {
	case ed25519.PublicKey, *ecdh.PublicKey, *ecdsa.PublicKey, *mldsa.PublicKey:
	default:
		return nil, nil, fmt.Errorf("unsupported public key type %T", pub)
	}
	return pub, priv, nil
}
