package crypto

import (
	"testing"
	"time"
)

func TestHOTPRFC4226Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := []struct {
		counter uint64
		want    string
	}{
		{0, "755224"},
		{1, "287082"},
		{2, "359152"},
		{3, "969429"},
		{4, "338314"},
	}
	for _, vector := range vectors {
		got, err := HOTP(secret, vector.counter, 6, AlgorithmSHA1)
		if err != nil {
			t.Fatal(err)
		}
		if got != vector.want {
			t.Errorf("HOTP(%d) = %s, want %s", vector.counter, got, vector.want)
		}
	}
}

func TestTOTPRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	cases := []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
	}
	for _, tc := range cases {
		got, err := TOTP(secret, time.Unix(tc.unix, 0), 30, 8, AlgorithmSHA1)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("TOTP(%d) = %s, want %s", tc.unix, got, tc.want)
		}
	}
}

func TestVerifyTOTPSkew(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111109, 0)
	code, err := TOTP(secret, now, 30, 6, AlgorithmSHA1)
	if err != nil {
		t.Fatal(err)
	}
	for _, delta := range []int{-1, 0, 1} {
		at := now.Add(time.Duration(delta*30) * time.Second)
		ok, err := VerifyTOTP(secret, code, at, 30, 6, 1, AlgorithmSHA1)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("code rejected at skew %d", delta)
		}
	}
	ok, err := VerifyTOTP(secret, "000000", now.Add(10*time.Minute), 30, 6, 1, AlgorithmSHA1)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("wrong code accepted")
	}
}

func TestOTPErrorsAndBase32(t *testing.T) {
	if _, err := HOTP([]byte("s"), 0, 0, AlgorithmSHA1); err == nil {
		t.Fatal("zero digits accepted")
	}
	if _, err := HOTP([]byte("s"), 0, 6, "MD5"); err == nil {
		t.Fatal("unsupported algorithm accepted")
	}
	if _, err := TOTP([]byte("s"), time.Now(), 0, 6, AlgorithmSHA1); err == nil {
		t.Fatal("zero period accepted")
	}
	encoded, err := NewOTPSecret(20)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DecodeBase32(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 20 || EncodeBase32(raw) != encoded {
		t.Fatal("base32 round trip failed")
	}
	if _, err := DecodeBase32("not base32!"); err == nil {
		t.Fatal("invalid base32 accepted")
	}
}
