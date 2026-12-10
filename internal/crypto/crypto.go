// Package crypto implements the client-side key derivation, authenticated
// encryption and one-time-password algorithms used by GophKeeper.
// The server never receives a plain password or a plain secret.
package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// KeySize is the length of the data key in bytes.
	KeySize = 32
	// SaltSize is the length of every random salt in bytes.
	SaltSize = 16
	// KDFTime is the Argon2id iteration count.
	KDFTime = 2
	// KDFMemory is the Argon2id memory cost in KiB.
	KDFMemory = 32 * 1024
	// KDFThreads is the Argon2id parallelism factor.
	KDFThreads = 2
)

var keyWrapAAD = []byte("gophkeeper:key-wrap:v1")

// NewSalt returns a cryptographically random salt of the requested size.
func NewSalt(size int) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("salt size must be positive")
	}
	salt := make([]byte, size)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	return salt, nil
}

// DeriveKey derives a 32-byte key from a password and salt with Argon2id.
func DeriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, KDFTime, KDFMemory, KDFThreads, KeySize)
}

// PHCParams is the non-secret part of an Argon2id PHC string. A client on a new
// device needs these values to rebuild the password verifier sent to the server.
type PHCParams struct {
	Memory  int
	Time    int
	Threads int
	Salt    []byte
	hash    []byte
}

// HashPassword returns an Argon2id PHC string for password verification.
// It deliberately uses a different salt from the data key KDF.
func HashPassword(password string) (string, error) {
	salt, err := NewSalt(SaltSize)
	if err != nil {
		return "", err
	}
	return HashPasswordWithParams(password, PHCParams{
		Memory: KDFMemory, Time: KDFTime, Threads: KDFThreads, Salt: salt,
	})
}

// HashPasswordWithParams builds a PHC string from explicit Argon2id parameters.
func HashPasswordWithParams(password string, params PHCParams) (string, error) {
	if err := validatePHCParams(params); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), params.Salt, uint32(params.Time), uint32(params.Memory), uint8(params.Threads), KeySize)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, params.Memory, params.Time, params.Threads,
		base64.RawStdEncoding.EncodeToString(params.Salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

// ParsePHC extracts the parameters and hash from an Argon2id PHC string.
// It rejects malformed strings and out-of-range parameters before any KDF work
// runs, so an attacker-controlled hash cannot be used as a DoS vector.
func ParsePHC(encoded string) (PHCParams, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return PHCParams{}, fmt.Errorf("invalid PHC header")
	}
	var params PHCParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &params.Memory, &params.Time, &params.Threads); err != nil {
		return PHCParams{}, fmt.Errorf("invalid PHC parameters: %w", err)
	}
	var err error
	if params.Salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return PHCParams{}, fmt.Errorf("invalid PHC salt: %w", err)
	}
	if params.hash, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil {
		return PHCParams{}, fmt.Errorf("invalid PHC hash: %w", err)
	}
	if err = validatePHCParams(params); err != nil {
		return PHCParams{}, err
	}
	return params, nil
}

// VerifyPassword compares a PHC string with a password in constant time.
func VerifyPassword(encoded, password string) bool {
	params, err := ParsePHC(encoded)
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), params.Salt, uint32(params.Time), uint32(params.Memory), uint8(params.Threads), KeySize)
	return subtle.ConstantTimeCompare(got, params.hash) == 1
}

// RecomputePasswordHash rebuilds the verifier from a PHC string and a password.
// The server returns its stored PHC on login so the client can send the same
// verifier again without ever sending the plain password.
func RecomputePasswordHash(encoded, password string) (string, error) {
	params, err := ParsePHC(encoded)
	if err != nil {
		return "", err
	}
	return HashPasswordWithParams(password, params)
}

func validatePHCParams(params PHCParams) error {
	if params.Memory <= 0 || params.Memory > 1024*1024 ||
		params.Time <= 0 || params.Time > 100 ||
		params.Threads <= 0 || params.Threads > 16 {
		return fmt.Errorf("PHC parameters out of range")
	}
	if len(params.Salt) != SaltSize {
		return fmt.Errorf("invalid PHC salt length")
	}
	if len(params.hash) != 0 && len(params.hash) != KeySize {
		return fmt.Errorf("invalid PHC hash length")
	}
	return nil
}

// WrapKey encrypts a data key under a key derived from the user's password.
func WrapKey(dataKey, wrappingKey []byte) (ciphertext, nonce []byte, err error) {
	return Encrypt(wrappingKey, keyWrapAAD, dataKey)
}

// UnwrapKey reverses WrapKey.
func UnwrapKey(ciphertext, nonce, wrappingKey []byte) ([]byte, error) {
	return Decrypt(wrappingKey, keyWrapAAD, ciphertext, nonce)
}

// Encrypt seals plaintext with XChaCha20-Poly1305. AAD binds the ciphertext to
// its record identity; callers should pass userID||secretID.
func Encrypt(key, aad, plaintext []byte) (ciphertext, nonce []byte, err error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, fmt.Errorf("create AEAD: %w", err)
	}
	nonce = make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = aead.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// Decrypt opens a ciphertext produced by Encrypt.
func Decrypt(key, aad, ciphertext, nonce []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return plaintext, nil
}

// NewDataKey returns a fresh random 32-byte data key.
func NewDataKey() ([]byte, error) { return NewSalt(KeySize) }

// NewID returns a random RFC 4122 version 4 UUID used for users, secrets and
// refresh token families.
func NewID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate ID: %w", err)
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[:4], buf[4:6], buf[6:8], buf[8:10], buf[10:]), nil
}
