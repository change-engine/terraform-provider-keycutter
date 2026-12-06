package provider

import (
	"context"
	"fmt"

	"github.com/change-engine/terraform-provider-keycutter/internal/keycutter"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// cutter is one provider function. Its parameters are strings, numbers or bools, read in order into
// args as string, int64 and bool, and run returns a string or a map[string]string.
type cutter struct {
	name, summary, description string
	params                     []function.Parameter
	run                        func(args []any) (any, error)
	returnsMap                 bool
}

var _ function.Function = &cutter{}

func (c *cutter) Metadata(_ context.Context, _ function.MetadataRequest, resp *function.MetadataResponse) {
	resp.Name = c.name
}

func (c *cutter) Definition(_ context.Context, _ function.DefinitionRequest, resp *function.DefinitionResponse) {
	resp.Definition = function.Definition{
		Summary:             c.summary,
		MarkdownDescription: c.description,
		Parameters:          c.params,
		Return:              function.StringReturn{},
	}
	if c.returnsMap {
		resp.Definition.Return = function.MapReturn{ElementType: types.StringType}
	}
}

func (c *cutter) Run(ctx context.Context, req function.RunRequest, resp *function.RunResponse) {
	targets := make([]any, len(c.params))
	for i, p := range c.params {
		switch p.(type) {
		case function.StringParameter:
			targets[i] = new(string)
		case function.Int64Parameter:
			targets[i] = new(int64)
		case function.BoolParameter:
			targets[i] = new(bool)
		default:
			resp.Error = function.NewFuncError(fmt.Sprintf("keycutter bug: unhandled parameter type %T", p))
			return
		}
	}
	if resp.Error = req.Arguments.Get(ctx, targets...); resp.Error != nil {
		return
	}
	args := make([]any, len(targets))
	for i, t := range targets {
		switch v := t.(type) {
		case *string:
			args[i] = *v
		case *int64:
			args[i] = *v
		case *bool:
			args[i] = *v
		}
	}
	out, err := c.run(args)
	if err != nil {
		resp.Error = function.NewFuncError(err.Error())
		return
	}
	resp.Error = resp.Result.Set(ctx, out)
}

func str(name, description string) function.Parameter {
	return function.StringParameter{Name: name, MarkdownDescription: description}
}

func num(name, description string) function.Parameter {
	return function.Int64Parameter{Name: name, MarkdownDescription: description}
}

func iterations(n int64) (int, error) {
	if n < 1 || n > 10_000_000 {
		return 0, fmt.Errorf("iterations must be 1 to 10,000,000, got %d", n)
	}
	return int(n), nil
}

const seedDoc = "32 random bytes in standard base64: a `random_bytes` resource's `base64`, with `length = 32`."

func newPrivateKeyPEM() function.Function {
	return &cutter{
		name:    "private_key_pem",
		summary: "An Ed25519, X25519, P-384 or ML-DSA-87 private key, as PKCS#8 PEM, from random bytes",
		description: "Turns random bytes into a PKCS#8 `PRIVATE KEY` PEM. For `ed25519` they are 32 bytes, the RFC 8032 seed; " +
			"for `x25519`, 32 bytes, the RFC 7748 scalar; for `p384`, 48 bytes, the ECDSA private scalar, which must be " +
			"below the curve's order (all but about one in 2^194 random values are); for `mldsa87`, 32 bytes, " +
			"the FIPS 204 seed, which every value makes a key from.",
		params: []function.Parameter{
			str("type", "`ed25519`, `x25519`, `p384` or `mldsa87`."),
			str("seed", "The random bytes in standard base64: a `random_bytes` resource's `base64`, with `length = 32`, or `48` for `p384`."),
		},
		run: func(a []any) (any, error) { return keycutter.PrivateKeyPEM(a[0].(string), a[1].(string)) },
	}
}

func newPublicKeyPEM() function.Function {
	return &cutter{
		name:        "public_key_pem",
		summary:     "The public key of a key PEM, as SubjectPublicKeyInfo PEM",
		description: "Gives the `PUBLIC KEY` PEM of an Ed25519, X25519 or ECDSA key.",
		params:      []function.Parameter{str("key", keyDoc)},
		run:         func(a []any) (any, error) { return keycutter.PublicKeyPEM(a[0].(string)) },
	}
}

const keyDoc = "A key PEM: PKCS#8 `PRIVATE KEY`, SEC 1 `EC PRIVATE KEY` or `PUBLIC KEY`, " +
	"holding an Ed25519, X25519 or ECDSA (P-256, P-384, P-521) key."

func newX25519PublicKey() function.Function {
	return &cutter{
		name:    "x25519_public_key",
		summary: "The raw X25519 public key of a raw secret key, as libsodium's crypto_box uses them",
		description: "Gives the 32-byte X25519 public key, in standard base64, of a 32-byte secret key in standard base64. " +
			"These are the keys of libsodium's `crypto_box` and of `sodium_key_pair`'s `public_key` and `secret_key`: " +
			"the secret key is the `random_bytes` itself.",
		params: []function.Parameter{str("secret_key", seedDoc)},
		run:    func(a []any) (any, error) { return keycutter.X25519PublicKey(a[0].(string)) },
	}
}

func newJWK() function.Function {
	return &cutter{
		name:    "jwk",
		summary: "The public JWK of a key, with its RFC 7638 thumbprint as kid",
		description: "Gives the public JWK of a key: `kty`, `crv`, `x` (and `y` for ECDSA), and `kid`, its RFC 7638 thumbprint. " +
			"It leaves out `alg` and `use`, which depend on what the key is for: `merge()` them in. " +
			"A JWKS is then `jsonencode({ keys = [...] })`.",
		params:     []function.Parameter{str("key", keyDoc)},
		returnsMap: true,
		run:        func(a []any) (any, error) { return keycutter.JWK(a[0].(string), false) },
	}
}

func newPrivateJWK() function.Function {
	return &cutter{
		name:        "private_jwk",
		summary:     "The private JWK of a key, with its RFC 7638 thumbprint as kid",
		description: "As `jwk`, with the private key as `d`.",
		params:      []function.Parameter{str("key", "A private key PEM, as for `jwk`.")},
		returnsMap:  true,
		run:         func(a []any) (any, error) { return keycutter.JWK(a[0].(string), true) },
	}
}

func newJWT() function.Function {
	return &cutter{
		name:    "jwt",
		summary: "An EdDSA-, ECDSA- or ML-DSA-signed JWT",
		description: "Signs `claims` as a compact JWS with the header `{\"alg\":alg,\"kid\":kid,\"typ\":\"JWT\"}`, " +
			"leaving `kid` out when it is empty. `alg` follows the key: `EdDSA` for Ed25519; `ES256`, `ES384` or `ES512` " +
			"for ECDSA on P-256, P-384 or P-521; `ML-DSA-87` and its siblings for ML-DSA (RFC 9964). All three sign " +
			"deterministically, Ed25519 by design (RFC 8032), ECDSA with RFC 6979's nonce and ML-DSA with FIPS 204's " +
			"deterministic variant, so the token only changes when the key or claims do. Put `iat` and `exp` in the claims, " +
			"derived from a fixed window rather than `timestamp()`, or the token changes on every plan.",
		params: []function.Parameter{
			str("key", "An Ed25519, ECDSA or ML-DSA private key PEM, as `private_key_pem(...)` or `tls_private_key`'s `private_key_pem` give it."),
			str("claims", "The claims, as a JSON object: `jsonencode({...})`."),
			str("kid", "The key ID to put in the header, such as `jwk(key).kid`, or `\"\"` for none."),
		},
		run: func(a []any) (any, error) { return keycutter.JWT(a[0].(string), a[1].(string), a[2].(string)) },
	}
}

func newScramSHA256() function.Function {
	return &cutter{
		name:    "scram_sha256",
		summary: "A PostgreSQL SCRAM-SHA-256 password verifier",
		description: "Gives the verifier PostgreSQL keeps in `pg_authid.rolpassword` for a SCRAM-SHA-256 password, " +
			"`SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, which `ALTER ROLE ... PASSWORD` accepts as it is.",
		params: []function.Parameter{
			str("password", "The password."),
			str("salt", "The salt in standard base64: a `random_bytes`'s `base64`. PostgreSQL uses 16 bytes."),
			num("iterations", "PostgreSQL's default, `scram_iterations`, is 4096."),
		},
		run: func(a []any) (any, error) {
			n, err := iterations(a[2].(int64))
			if err != nil {
				return nil, err
			}
			return keycutter.ScramSHA256(a[0].(string), a[1].(string), n)
		},
	}
}

func newPBKDF2() function.Function {
	return &cutter{
		name:    "pbkdf2",
		summary: "A PBKDF2-HMAC-SHA256 key, rendered through a format",
		description: "Derives a 32-byte PBKDF2-HMAC-SHA256 key and renders it through `format`, a Go template with " +
			"`.Key` and `.Salt` (raw bytes), `.Iterations`, and `bin N value`, which writes an integer as N big-endian bytes. " +
			"The result is the standard base64 of what it renders. `{{printf \"%s\" .Key}}` gives the key alone. " +
			"It matches `change-engine/pbkdf2`'s `pbkdf2_key`, given that resource's salt.",
		params: []function.Parameter{
			str("password", "The password."),
			str("salt", "The salt in standard base64: a `random_bytes`'s `base64`. `pbkdf2_key` used 16 bytes."),
			num("iterations", "`pbkdf2_key`'s default was 100000."),
			str("format", "The Go template to render."),
		},
		run: func(a []any) (any, error) {
			n, err := iterations(a[2].(int64))
			if err != nil {
				return nil, err
			}
			return keycutter.PBKDF2(a[0].(string), a[1].(string), n, a[3].(string))
		},
	}
}
