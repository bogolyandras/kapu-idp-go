package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// RandomToken returns n random bytes from crypto/rand, base64url-encoded
// without padding. Use n >= 16 (128 bits) for anything security relevant.
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashToken returns the hex SHA-256 of a high-entropy token (session IDs,
// auth codes, refresh tokens, client secrets). These are stored instead of the
// token itself so a leaked database does not leak usable credentials. SHA-256
// is appropriate here only because the inputs are random, not user-chosen.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
