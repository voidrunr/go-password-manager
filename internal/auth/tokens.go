package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/voidrunr/gophkeeper/internal/crypto"
)

// NewRefreshToken creates an opaque token, its storage hash and a new family
// identifier. Only the hash is ever written to the database.
func NewRefreshToken() (plain, hash, family string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", "", fmt.Errorf("generate refresh token: %w", err)
	}
	plain = base64.RawURLEncoding.EncodeToString(raw)
	family, err = crypto.NewID()
	if err != nil {
		return "", "", "", err
	}
	return plain, HashRefreshToken(plain), family, nil
}

// HashRefreshToken returns the hex-encoded SHA-256 digest of a refresh token.
func HashRefreshToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}
