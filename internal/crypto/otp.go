package crypto

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"strings"
	"time"
)

// OTP algorithms supported by the client.
const (
	AlgorithmSHA1   = "SHA1"
	AlgorithmSHA256 = "SHA256"
	AlgorithmSHA512 = "SHA512"
)

// NewOTPSecret returns a base32-encoded random secret with no padding.
func NewOTPSecret(size int) (string, error) {
	raw, err := NewSalt(size)
	if err != nil {
		return "", err
	}
	return EncodeBase32(raw), nil
}

// EncodeBase32 encodes raw bytes as an unpadded uppercase base32 string.
func EncodeBase32(raw []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// DecodeBase32 decodes an unpadded or padded uppercase base32 string.
func DecodeBase32(encoded string) ([]byte, error) {
	value := strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(encoded, " ", "")))
	if raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(value); err == nil {
		return raw, nil
	}
	return base32.StdEncoding.DecodeString(value)
}

// HOTP computes an RFC 4226 one-time password for counter using HMAC-SHA1,
// SHA256 or SHA512. Digits must be between 1 and 9.
func HOTP(secret []byte, counter uint64, digits int, algorithm string) (string, error) {
	if digits < 1 || digits > 9 {
		return "", fmt.Errorf("digits must be between 1 and 9")
	}
	newHash, err := otpHash(algorithm)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)
	mac := hmac.New(newHash, secret)
	_, _ = mac.Write(buf)
	sum := mac.Sum(nil)
	offset := int(sum[len(sum)-1] & 0x0f)
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%mod), nil
}

// TOTP computes an RFC 6238 time-based one-time password at the given time.
func TOTP(secret []byte, at time.Time, period, digits int, algorithm string) (string, error) {
	if period <= 0 {
		return "", fmt.Errorf("period must be positive")
	}
	return HOTP(secret, uint64(at.Unix()/int64(period)), digits, algorithm)
}

// VerifyTOTP checks code against the codes at the current step and skew steps
// before and after it, using constant-time comparison.
func VerifyTOTP(secret []byte, code string, at time.Time, period, digits, skew int, algorithm string) (bool, error) {
	valid := false
	for delta := -skew; delta <= skew; delta++ {
		candidate, err := TOTP(secret, at.Add(time.Duration(delta*period)*time.Second), period, digits, algorithm)
		if err != nil {
			return false, err
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			valid = true
		}
	}
	return valid, nil
}

// otpHash resolves an algorithm name to its constructor.
func otpHash(algorithm string) (func() hash.Hash, error) {
	switch strings.ToUpper(algorithm) {
	case "", AlgorithmSHA1:
		return sha1.New, nil
	case AlgorithmSHA256:
		return sha256.New, nil
	case AlgorithmSHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("unsupported OTP algorithm %q", algorithm)
	}
}
