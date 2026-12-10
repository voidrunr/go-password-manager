package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/repository"
)

func TestUsers(t *testing.T) {
	store := New()
	ctx := context.Background()
	user := &domain.User{Login: "alice", PasswordHash: "hash"}
	if err := store.Users().Create(ctx, user); err != nil {
		t.Fatal(err)
	}
	if user.ID == "" || user.CreatedAt.IsZero() {
		t.Fatal("create did not populate server-owned fields")
	}
	got, err := store.Users().GetByLogin(ctx, "alice")
	if err != nil || got.Login != "alice" {
		t.Fatalf("get: %v %#v", err, got)
	}
	if _, err = store.Users().GetByLogin(ctx, "bob"); !errors.Is(err, domain.ErrUserNotFound) {
		t.Fatalf("got %v, want ErrUserNotFound", err)
	}
	if err = store.Users().Create(ctx, &domain.User{Login: "alice"}); !errors.Is(err, domain.ErrUserExists) {
		t.Fatalf("got %v, want ErrUserExists", err)
	}
	if err = store.Users().Create(ctx, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
}

func TestTokens(t *testing.T) {
	store := New()
	ctx := context.Background()
	first := &domain.RefreshToken{Hash: "one", UserID: "u", FamilyID: "f", ExpiresAt: time.Now().Add(time.Hour)}
	if err := store.Tokens().Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	got, err := store.Tokens().Get(ctx, "one")
	if err != nil || got.UserID != "u" {
		t.Fatalf("get: %v %#v", err, got)
	}
	if _, err = store.Tokens().Get(ctx, "missing"); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("got %v, want ErrInvalidToken", err)
	}
	second := &domain.RefreshToken{Hash: "two", UserID: "u", FamilyID: "f", ExpiresAt: time.Now().Add(time.Hour)}
	if err = store.Tokens().Rotate(ctx, "one", second); err != nil {
		t.Fatal(err)
	}
	old, _ := store.Tokens().Get(ctx, "one")
	if !old.Revoked {
		t.Fatal("old token was not revoked")
	}
	if err = store.Tokens().Rotate(ctx, "one", second); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("reused token accepted: %v", err)
	}
	if err = store.Tokens().RevokeFamily(ctx, "f"); err != nil {
		t.Fatal(err)
	}
	newToken, _ := store.Tokens().Get(ctx, "two")
	if !newToken.Revoked {
		t.Fatal("family was not revoked")
	}
}

func TestSecretsLWW(t *testing.T) {
	now := time.Now()
	store := NewWithClock(func() time.Time { return now })
	ctx := context.Background()
	repo := store.Secrets()
	base := domain.Secret{
		ID: "s1", Ciphertext: []byte("a"), Nonce: []byte("n"),
		ClientUpdatedAt: now, ClientID: "client-a",
	}
	stored, applied, err := repo.Apply(ctx, "u", base)
	if err != nil || !applied || stored.Revision != 1 {
		t.Fatalf("first apply: %v %#v %v", err, stored, applied)
	}
	older := base
	older.Ciphertext = []byte("b")
	older.ClientUpdatedAt = now.Add(-time.Hour)
	current, applied, err := repo.Apply(ctx, "u", older)
	if err != nil || applied || string(current.Ciphertext) != "a" {
		t.Fatalf("older change applied: %v %#v %v", err, current, applied)
	}
	tie := base
	tie.Ciphertext = []byte("c")
	tie.ClientID = "client-z"
	current, applied, err = repo.Apply(ctx, "u", tie)
	if err != nil || !applied || string(current.Ciphertext) != "c" || current.Revision != 2 {
		t.Fatalf("tie broken incorrectly: %v %#v %v", err, current, applied)
	}
	tombstone := tie
	tombstone.Deleted = true
	tombstone.Ciphertext = nil
	current, applied, err = repo.Apply(ctx, "u", tombstone)
	if err != nil || !applied || !current.Deleted {
		t.Fatalf("tombstone lost tie: %v %#v %v", err, current, applied)
	}
	if _, err = repo.GetByID(ctx, "other", "s1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("cross-user read: %v", err)
	}
}

func TestSecretsPagination(t *testing.T) {
	store := New()
	ctx := context.Background()
	repo := store.Secrets()
	for i := 0; i < 3; i++ {
		_, _, err := repo.Apply(ctx, "u", domain.Secret{
			ID: string(rune('a' + i)), Ciphertext: []byte("x"), Nonce: []byte("n"),
			ClientUpdatedAt: time.Now(), ClientID: "c",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	items, err := repo.GetSince(ctx, "u", 0, 2)
	if err != nil || len(items) != 2 || items[0].Revision >= items[1].Revision {
		t.Fatalf("pagination: %v %#v", err, items)
	}
	items, err = repo.GetSince(ctx, "u", items[1].Revision, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("second page: %v %#v", err, items)
	}
	max, err := repo.MaxRevision(ctx, "u")
	if err != nil || max != 3 {
		t.Fatalf("max revision = %d, err %v", max, err)
	}
	if _, _, err = repo.Apply(ctx, "", domain.Secret{ID: "x"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
}

func TestNewer(t *testing.T) {
	now := time.Now()
	base := domain.Secret{ClientUpdatedAt: now, ClientID: "a"}
	if !repository.Newer(domain.Secret{ClientUpdatedAt: now.Add(time.Second)}, base) {
		t.Fatal("newer timestamp should win")
	}
	if repository.Newer(domain.Secret{ClientUpdatedAt: now.Add(-time.Second)}, base) {
		t.Fatal("older timestamp should lose")
	}
	if !repository.Newer(domain.Secret{ClientUpdatedAt: now, ClientID: "b"}, base) {
		t.Fatal("lexicographically larger client ID should win a tie")
	}
	if !repository.Compare(domain.Secret{ClientUpdatedAt: now.Add(time.Second), ClientID: "a"}, base) {
		t.Fatal("Compare should normalise timestamps")
	}
}
