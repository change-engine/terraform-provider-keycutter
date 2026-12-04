package keycutter

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"text/template"
)

// ScramSHA256 gives the verifier PostgreSQL stores for a SCRAM-SHA-256 password (RFC 5802, RFC 7677):
// SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>, in standard base64.
func ScramSHA256(password, saltB64 string, iterations int) (string, error) {
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return "", fmt.Errorf("salt is not standard base64: %w", err)
	}
	if len(salt) == 0 {
		return "", errors.New("salt is empty")
	}
	if iterations < 1 {
		return "", errors.New("iterations must be at least 1")
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	serverKey := hmacSHA256(salted, "Server Key")
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, saltB64, enc(storedKey[:]), enc(serverKey)), nil
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

// PBKDF2 derives a 32-byte PBKDF2-HMAC-SHA256 key and renders it through format, a Go text/template
// with .Key, .Salt (both raw bytes) and .Iterations, and bin, which writes an integer as that many
// big-endian bytes. The result is standard base64 of the rendered bytes. This is the pbkdf2_key
// resource of change-engine/pbkdf2, with the salt passed in rather than generated, so the same
// password, salt and format give the same bytes as it did.
func PBKDF2(password, saltB64 string, iterations int, format string) (string, error) {
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return "", fmt.Errorf("salt is not standard base64: %w", err)
	}
	if iterations < 1 {
		return "", errors.New("iterations must be at least 1")
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	tmpl, err := template.New("format").Funcs(template.FuncMap{"bin": bin}).Parse(format)
	if err != nil {
		return "", fmt.Errorf("format: %w", err)
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, struct {
		Iterations int
		Salt, Key  []byte
	}{iterations, salt, key}); err != nil {
		return "", fmt.Errorf("format: %w", err)
	}
	return base64.StdEncoding.EncodeToString(out.Bytes()), nil
}

func bin(n int, v int) (string, error) {
	if n < 1 || n > 8 {
		return "", fmt.Errorf("bin: length must be 1 to 8, got %d", n)
	}
	if v < 0 || (n < 8 && uint64(v) >= 1<<(8*n)) {
		return "", fmt.Errorf("bin: %d does not fit in %d bytes", v, n)
	}
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(v))
	return string(b[8-n:]), nil
}
