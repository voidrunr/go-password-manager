package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/repository/memory"
)

func testService(t *testing.T) (*Service, *memory.Memory) {
	t.Helper()
	store := memory.New()
	svc := New(store.Users(), store.Tokens(), NewJWTManager("0123456789abcdef0123456789abcdef", time.Hour))
	return svc, store
}

func testRegisterRequest(t *testing.T, login string) domain.RegisterRequest {
	t.Helper()
	hash, err := crypto.HashPassword("password")
	if err != nil {
		t.Fatal(err)
	}
	return domain.RegisterRequest{
		Login:        login,
		PasswordHash: hash,
		KDFSalt:      []byte("salt-salt-salt-16"),
		WrappedKey:   []byte("wrapped-key-material"),
		WrapNonce:    []byte("nonce12bytes"),
	}
}

func TestRegisterLogin(t *testing.T) {
	svc, _ := testService(t)
	req := testRegisterRequest(t, "alice")
	pair, err := svc.Register(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if pair.AccessToken == "" || pair.RefreshToken == "" {
		t.Fatal("empty token pair")
	}
	userID, err := svc.UserIDFromAccessToken(pair.AccessToken)
	if err != nil || userID == "" {
		t.Fatalf("access token rejected: %v", err)
	}
	result, err := svc.Login(context.Background(), domain.Credentials{Login: "alice", PasswordHash: req.PasswordHash})
	if err != nil {
		t.Fatal(err)
	}
	if string(result.KDFSalt) != string(req.KDFSalt) || string(result.WrappedKey) != string(req.WrappedKey) {
		t.Fatal("key material was not returned")
	}
}

func TestLoginRejectsWrongCredentials(t *testing.T) {
	svc, _ := testService(t)
	req := testRegisterRequest(t, "bob")
	if _, err := svc.Register(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Login(context.Background(), domain.Credentials{Login: "bob", PasswordHash: "$argon2id$wrong"})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("got %v, want ErrInvalidCredentials", err)
	}
	_, err = svc.Login(context.Background(), domain.Credentials{Login: "nobody", PasswordHash: req.PasswordHash})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("got %v, want ErrInvalidCredentials", err)
	}
}

func TestRegisterValidationAndDuplicate(t *testing.T) {
	svc, _ := testService(t)
	req := testRegisterRequest(t, "carol")
	if _, err := svc.Register(context.Background(), domain.RegisterRequest{Login: "x"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
	if _, err := svc.Register(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(context.Background(), req); !errors.Is(err, domain.ErrUserExists) {
		t.Fatalf("got %v, want ErrUserExists", err)
	}
}

func TestRefreshRotationAndReuseDetection(t *testing.T) {
	svc, _ := testService(t)
	pair, err := svc.Register(context.Background(), testRegisterRequest(t, "dave"))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := svc.Refresh(context.Background(), pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.RefreshToken == pair.RefreshToken || rotated.AccessToken == pair.AccessToken {
		t.Fatal("tokens were not rotated")
	}
	if _, err = svc.Refresh(context.Background(), pair.RefreshToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("reuse accepted: %v", err)
	}
	if _, err = svc.Refresh(context.Background(), rotated.RefreshToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("family was not revoked: %v", err)
	}
}

func TestRefreshExpiredAndLogout(t *testing.T) {
	svc, _ := testService(t)
	now := time.Now()
	svc.now = func() time.Time { return now }
	pair, err := svc.Register(context.Background(), testRegisterRequest(t, "eve"))
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return now.Add(RefreshTTL + time.Hour) }
	if _, err = svc.Refresh(context.Background(), pair.RefreshToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expired token accepted: %v", err)
	}
	svc.now = func() time.Time { return now }
	if err = svc.Logout(context.Background(), pair.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Refresh(context.Background(), pair.RefreshToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("logged out token accepted: %v", err)
	}
}

func TestJWTManagerRejectsTamperedAndExpired(t *testing.T) {
	m := NewJWTManager("0123456789abcdef0123456789abcdef", time.Minute)
	now := time.Now()
	m.now = func() time.Time { return now }
	token, err := m.Issue("user-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Parse(token + "x"); err == nil {
		t.Fatal("tampered token accepted")
	}
	other := NewJWTManager("fedcba9876543210fedcba9876543210", time.Minute)
	if _, err = other.Parse(token); err == nil {
		t.Fatal("token accepted with wrong secret")
	}
	m.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err = m.Parse(token); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestHashRefreshToken(t *testing.T) {
	a, b, family, err := NewRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	if a == b || family == "" || HashRefreshToken(a) == a {
		t.Fatal("token material is not opaque")
	}
}
