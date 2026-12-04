# Terraform Provider keycutter

[![OpenTofu registry](https://img.shields.io/badge/opentofu-docs-success)](https://search.opentofu.org/provider/change-engine/keycutter/latest)

Cuts keys, hashes and tokens from `random_bytes`, as provider-defined functions (OpenTofu 1.7+, Terraform 1.8+).

The randomness comes from `hashicorp/random`, and everything here is deterministic crypto on it: the same inputs give
the same output on every plan, so there are no resources and nothing but the caller's own state. That is also why
`jwt` only signs with Ed25519, whose signatures are deterministic, unlike ECDSA's.

| Function | Gives |
|---|---|
| `private_key_pem(type, seed)` | An Ed25519 or X25519 PKCS#8 private key from 32 random bytes |
| `public_key_pem(key)` | The SubjectPublicKeyInfo PEM of a key |
| `x25519_public_key(secret_key)` | The raw X25519 public key of a raw secret key, as libsodium's `crypto_box` uses them |
| `jwk(key)` / `private_jwk(key)` | A key's JWK, with its RFC 7638 thumbprint as `kid` |
| `jwt(key, claims, kid)` | An EdDSA-signed JWT |
| `scram_sha256(password, salt, iterations)` | A PostgreSQL SCRAM-SHA-256 password verifier |
| `pbkdf2(password, salt, iterations, format)` | A PBKDF2-HMAC-SHA256 key rendered through a template, as `change-engine/pbkdf2`'s `pbkdf2_key` |

Anything cut from a sensitive value is sensitive: wrap public keys and JWKS in `nonsensitive()` to output them.

## Developing

`go test ./...` runs the tests, which check each function against RFC test vectors. `go generate ./...` formats the
examples and regenerates `docs/`. A tag `v*` releases it.
