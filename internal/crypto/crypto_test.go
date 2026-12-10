package crypto

import (
	"bytes"
	"testing"
)

func TestDeriveKeyDeterministic(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, SaltSize)
	first := DeriveKey("correct horse battery staple", salt)
	second := DeriveKey("correct horse battery staple", salt)
	if !bytes.Equal(first, second) {
		t.Fatal("derivation is not deterministic")
	}
	if len(first) != KeySize {
		t.Fatalf("key length = %d, want %d", len(first), KeySize)
	}
	if bytes.Equal(first, DeriveKey("other password", salt)) {
		t.Fatal("different passwords produced the same key")
	}
}

func TestWrapUnwrapRoundTrip(t *testing.T) {
	dataKey, err := NewDataKey()
	if err != nil {
		t.Fatal(err)
	}
	wrappingKey := DeriveKey("password", bytes.Repeat([]byte{1}, SaltSize))
	wrapped, nonce, err := WrapKey(dataKey, wrappingKey)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wrapped, dataKey) {
		t.Fatal("wrapped key is identical to plaintext")
	}
	got, err := UnwrapKey(wrapped, nonce, wrappingKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, dataKey) {
		t.Fatal("unwrapped key differs from original")
	}
}

func TestDecryptRejectsWrongKeyAndAAD(t *testing.T) {
	key := bytes.Repeat([]byte{3}, KeySize)
	ciphertext, nonce, err := Encrypt(key, []byte("user|secret"), []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(bytes.Repeat([]byte{4}, KeySize), []byte("user|secret"), ciphertext, nonce); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := Decrypt(key, []byte("user|other"), ciphertext, nonce); err == nil {
		t.Fatal("wrong AAD accepted")
	}
	if _, err := Decrypt(key, []byte("user|secret"), ciphertext[:len(ciphertext)-1], nonce); err == nil {
		t.Fatal("truncated ciphertext accepted")
	}
}

func TestHashPasswordVerify(t *testing.T) {
	encoded, err := HashPassword("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(encoded, "s3cret") {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(encoded, "wrong") {
		t.Fatal("wrong password accepted")
	}
	for _, malformed := range []string{"", "$argon2id$v=19$m=1,t=1,p=1$bad$bad", "$pbkdf2$v=19$m=1,t=1,p=1$c2FsdA$c2FsdA"} {
		if VerifyPassword(malformed, "s3cret") {
			t.Fatalf("malformed hash accepted: %q", malformed)
		}
	}
}

func TestRecomputePasswordHash(t *testing.T) {
	encoded, err := HashPassword("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	recomputed, err := RecomputePasswordHash(encoded, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if recomputed != encoded {
		t.Fatal("recomputed verifier differs from original")
	}
	if !VerifyPassword(recomputed, "s3cret") {
		t.Fatal("recomputed verifier failed validation")
	}
	if _, err = RecomputePasswordHash("malformed", "s3cret"); err == nil {
		t.Fatal("malformed PHC accepted")
	}
}

func TestNewSaltRandom(t *testing.T) {
	if _, err := NewSalt(0); err == nil {
		t.Fatal("zero size accepted")
	}
	a, err := NewSalt(SaltSize)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSalt(SaltSize)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two salts are equal")
	}
}
