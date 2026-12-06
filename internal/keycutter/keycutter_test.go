package keycutter

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// RFC 8037 appendix A.1: the Ed25519 key, as standard base64 (d) and its public x.
const (
	rfc8037Seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
	rfc8037X    = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	// The same key as PKCS#8, from Python's cryptography.
	rfc8037PEM = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----\n"
)

// RFC 7748 section 6.1: Alice's X25519 keys, and her private key as PKCS#8, from Python's cryptography.
const (
	aliceSecret = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
	alicePublic = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
	alicePEM    = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n-----END PRIVATE KEY-----\n"
)

// A P-256 key with d = 0x1234...cdef, as SEC 1 (tls_private_key's private_key_pem), with x, y and
// the RFC 7638 thumbprint from Python's cryptography.
const (
	p256PEM = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBI0VniQq83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83voAoGCCqGSM49\nAwEHoUQDQgAERxw+dYxJBChbun5TEY7Q9SSt6wdX0lvS+Oew1236cUzdUg96yoqL\nkXrMN/Ud6PDJu+OthYOC5wLcJaEtCfeoWA==\n-----END EC PRIVATE KEY-----\n"
	p256X   = "Rxw-dYxJBChbun5TEY7Q9SSt6wdX0lvS-Oew1236cUw"
	p256Y   = "3VIPesqKi5F6zDf1HejwybvjrYWDgucC3CWhLQn3qFg"
	p256Kid = "D8HvZq-fumkXpCwYIpjAPoqJx7WoEcJUS7tPPyIEJKI"
)

// ok(f())(t) is f's value, failing the test if f returned an error.
func ok[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestPrivateKeyPEM(t *testing.T) {
	if got := ok(PrivateKeyPEM("ed25519", rfc8037Seed))(t); got != rfc8037PEM {
		t.Errorf("ed25519:\n%s\nwant\n%s", got, rfc8037PEM)
	}
	if got := ok(PrivateKeyPEM("x25519", aliceSecret))(t); got != alicePEM {
		t.Errorf("x25519:\n%s\nwant\n%s", got, alicePEM)
	}
	for _, bad := range []struct{ typ, seed string }{
		{"rsa", rfc8037Seed},
		{"ed25519", "c2hvcnQ="},
		{"ed25519", "not base64!"},
	} {
		if _, err := PrivateKeyPEM(bad.typ, bad.seed); err == nil {
			t.Errorf("PrivateKeyPEM(%q, %q): no error", bad.typ, bad.seed)
		}
	}
}

func TestX25519PublicKey(t *testing.T) {
	if got := ok(X25519PublicKey(aliceSecret))(t); got != alicePublic {
		t.Errorf("got %s, want %s", got, alicePublic)
	}
}

func TestJWK(t *testing.T) {
	// RFC 8037 appendix A.2 and A.3: the public JWK and its thumbprint.
	got := ok(JWK(rfc8037PEM, false))(t)
	want := map[string]string{"kty": "OKP", "crv": "Ed25519", "x": rfc8037X, "kid": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"}
	assertMap(t, "ed25519", got, want)

	priv := ok(JWK(rfc8037PEM, true))(t)
	want["d"] = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
	assertMap(t, "ed25519 private", priv, want)

	got = ok(JWK(p256PEM, false))(t)
	assertMap(t, "p-256", got, map[string]string{"kty": "EC", "crv": "P-256", "x": p256X, "y": p256Y, "kid": p256Kid})

	// From the public PEM, the same JWK.
	pub := ok(PublicKeyPEM(p256PEM))(t)
	assertMap(t, "p-256 from public", ok(JWK(pub, false))(t), got)
	if _, err := JWK(pub, true); err == nil {
		t.Error("private JWK of a public key: no error")
	}

	x := ok(JWK(alicePEM, false))(t)
	if x["kty"] != "OKP" || x["crv"] != "X25519" || x["x"] != b64url.EncodeToString(ok(base64.StdEncoding.DecodeString(alicePublic))(t)) {
		t.Errorf("x25519: %v", x)
	}
}

func assertMap(t *testing.T, name string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: got %v, want %v", name, got, want)
		return
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s = %q, want %q", name, k, got[k], v)
		}
	}
}

func TestSignJWS(t *testing.T) {
	// RFC 8037 appendix A.4.
	key := ed25519.NewKeyFromSeed(ok(base64.StdEncoding.DecodeString(rfc8037Seed))(t))
	got := SignJWS(key, []byte(`{"alg":"EdDSA"}`), []byte("Example of Ed25519 signing"))
	want := "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}

func TestJWT(t *testing.T) {
	claims := `{"exp": 1700000000, "role": "anon"}`
	tok := ok(JWT(rfc8037PEM, claims, "k1"))(t)
	if again := ok(JWT(rfc8037PEM, claims, "k1"))(t); again != tok {
		t.Error("not deterministic")
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	if h := string(ok(b64url.DecodeString(parts[0]))(t)); h != `{"alg":"EdDSA","kid":"k1","typ":"JWT"}` {
		t.Errorf("header %s", h)
	}
	if p := string(ok(b64url.DecodeString(parts[1]))(t)); p != `{"exp":1700000000,"role":"anon"}` {
		t.Errorf("payload %s", p)
	}
	pub := ed25519.NewKeyFromSeed(ok(base64.StdEncoding.DecodeString(rfc8037Seed))(t)).Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), ok(b64url.DecodeString(parts[2]))(t)) {
		t.Error("signature does not verify")
	}

	noKid := ok(JWT(rfc8037PEM, claims, ""))(t)
	var h map[string]any
	_ = json.Unmarshal(ok(b64url.DecodeString(strings.Split(noKid, ".")[0]))(t), &h)
	if _, ok := h["kid"]; ok {
		t.Error("empty kid is in the header")
	}

	for name, c := range map[string]string{"array": `[1]`, "null": `null`, "string": `"x"`, "invalid": `{`} {
		if _, err := JWT(rfc8037PEM, c, ""); err == nil {
			t.Errorf("%s claims: no error", name)
		}
	}
	if h := string(ok(b64url.DecodeString(strings.Split(ok(JWT(p256PEM, claims, ""))(t), ".")[0]))(t)); h != `{"alg":"ES256","typ":"JWT"}` {
		t.Errorf("P-256 header %s", h)
	}
	if _, err := JWT(alicePEM, claims, ""); err == nil {
		t.Error("X25519 key: no error")
	}
}

func TestScramSHA256(t *testing.T) {
	// RFC 7677's password and salt. The keys are from Python's hashlib and hmac, which reproduce
	// RFC 7677's ClientProof from them.
	got := ok(ScramSHA256("pencil", "W22ZaJ0SNY7soEsUEjb6gQ==", 4096))(t)
	want := "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}

func TestPBKDF2(t *testing.T) {
	salt := base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	// The format ecu's *_TOKEN_HASH resources use; the expected bytes are from Python's hashlib.
	got := ok(PBKDF2("correct horse", salt, 100000, `v01{{printf "%s" .Salt}}{{bin 3 .Iterations}}{{printf "%s" .Key}}`))(t)
	want := "djAxAAECAwQFBgcICQoLDA0ODwGGoFfywvBzl0jVFkGbBiqIRmYyPFg+pK4WVQSoH3tTxioJ"
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
	// RFC 7914 section 11: PBKDF2-HMAC-SHA-256, P = "passwd", S = "salt", c = 1, first 32 bytes.
	got = ok(PBKDF2("passwd", base64.StdEncoding.EncodeToString([]byte("salt")), 1, `{{printf "%s" .Key}}`))(t)
	if hex := base64ToHex(t, got); hex != "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" {
		t.Errorf("RFC 7914: %s", hex)
	}
	if _, err := PBKDF2("p", salt, 1, `{{bin 1 300}}`); err == nil {
		t.Error("bin overflow: no error")
	}
}

func base64ToHex(t *testing.T, s string) string {
	b := ok(base64.StdEncoding.DecodeString(s))(t)
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// RFC 6979 appendix A.2.6: the P-384 key, its public point, and its SHA-384 signature of "sample".
const (
	rfc6979P384D  = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5"
	rfc6979P384Ux = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"
	rfc6979P384Uy = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"
	rfc6979P384R  = "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46"
	rfc6979P384S  = "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"
)

func hexB64(t *testing.T, h string) []byte {
	t.Helper()
	return ok(hex.DecodeString(h))(t)
}

func TestPrivateKeyPEMP384(t *testing.T) {
	seed := base64.StdEncoding.EncodeToString(hexB64(t, rfc6979P384D))
	jwk := ok(JWK(ok(PrivateKeyPEM("p384", seed))(t), true))(t)
	b64 := func(h string) string { return b64url.EncodeToString(hexB64(t, h)) }
	want := map[string]string{"kty": "EC", "crv": "P-384", "x": b64(rfc6979P384Ux), "y": b64(rfc6979P384Uy), "d": b64(rfc6979P384D)}
	want["kid"] = Thumbprint(want)
	assertMap(t, "p384", jwk, want)
	if _, err := PrivateKeyPEM("p384", rfc8037Seed); err == nil {
		t.Error("a 32-byte seed for p384: no error")
	}
	// The curve's order is above every 48-byte value with this prefix, so the scalar is out of range.
	if _, err := PrivateKeyPEM("p384", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 48))); err == nil {
		t.Error("a scalar above the order: no error")
	}
}

func TestSignJWSECDSAP384(t *testing.T) {
	seed := base64.StdEncoding.EncodeToString(hexB64(t, rfc6979P384D))
	_, priv := ok2(ParseKey(ok(PrivateKeyPEM("p384", seed))(t)))(t)
	key := priv.(*ecdsa.PrivateKey)

	// Go's deterministic nonce gives RFC 6979's signature, in the R || S form JWS uses.
	sum := sha512.Sum384([]byte("sample"))
	der := ok(key.Sign(nil, sum[:], crypto.SHA384))(t)
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		t.Fatal(err)
	}
	if r, s := fmt.Sprintf("%096X", rs.R), fmt.Sprintf("%096X", rs.S); r != rfc6979P384R || s != rfc6979P384S {
		t.Errorf("r, s = %s, %s\nwant %s, %s", r, s, rfc6979P384R, rfc6979P384S)
	}

	claims := `{"exp": 1700000000, "role": "anon"}`
	tok := ok(JWT(ok(PrivateKeyPEM("p384", seed))(t), claims, "k1"))(t)
	if again := ok(JWT(ok(PrivateKeyPEM("p384", seed))(t), claims, "k1"))(t); again != tok {
		t.Error("not deterministic")
	}
	parts := strings.Split(tok, ".")
	if h := string(ok(b64url.DecodeString(parts[0]))(t)); h != `{"alg":"ES384","kid":"k1","typ":"JWT"}` {
		t.Errorf("header %s", h)
	}
	sig := ok(b64url.DecodeString(parts[2]))(t)
	if len(sig) != 96 {
		t.Fatalf("signature is %d bytes, want 96", len(sig))
	}
	digest := sha512.Sum384([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
		t.Error("ES384 signature does not verify")
	}
}

func ok2[A, B any](a A, b B, err error) func(*testing.T) (A, B) {
	return func(t *testing.T) (A, B) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
}
