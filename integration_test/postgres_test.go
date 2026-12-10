//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/migrate"
	"github.com/voidrunr/gophkeeper/internal/repository/postgres"
)

func TestPostgresRepository(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	repo, err := postgres.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repo.Close()
	})
	if err = migrate.Up(ctx, repo.DB()); err != nil {
		t.Fatal(err)
	}

	login := fmt.Sprintf("it-%d", time.Now().UnixNano())
	user := &domain.User{
		Login:        login,
		PasswordHash: "$argon2id$v=19$m=65536,t=1,p=4$c2FsdA$dmFsdWU",
		KDFSalt:      []byte("kdf-salt"),
		WrappedKey:   []byte("wrapped-key"),
		WrapNonce:    []byte("wrap-nonce"),
	}
	if err = repo.Users().Create(ctx, user); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = repo.DB().ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, user.ID)
	})

	got, err := repo.Users().GetByLogin(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != user.ID || !bytes.Equal(got.WrappedKey, user.WrappedKey) {
		t.Fatalf("loaded user = %+v", got)
	}

	duplicate := *user
	duplicate.ID = ""
	if err = repo.Users().Create(ctx, &duplicate); !errors.Is(err, domain.ErrUserExists) {
		t.Fatalf("duplicate error = %v", err)
	}

	id, err := crypto.NewID()
	if err != nil {
		t.Fatal(err)
	}
	secret := domain.Secret{
		ID:              id,
		Ciphertext:      []byte("ciphertext"),
		Nonce:           []byte("nonce"),
		ClientUpdatedAt: time.Now().UTC(),
		ClientID:        "integration-client",
	}
	stored, applied, err := repo.Secrets().Apply(ctx, user.ID, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !applied || stored.Revision == 0 {
		t.Fatalf("first apply = %+v, applied=%v", stored, applied)
	}

	stale := secret
	stale.Ciphertext = []byte("stale")
	stale.ClientUpdatedAt = secret.ClientUpdatedAt.Add(-time.Hour)
	effective, applied, err := repo.Secrets().Apply(ctx, user.ID, stale)
	if err != nil {
		t.Fatal(err)
	}
	if applied || effective.Revision != stored.Revision {
		t.Fatalf("stale apply = %+v, applied=%v", effective, applied)
	}

	items, err := repo.Secrets().GetSince(ctx, user.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || !bytes.Equal(items[0].Ciphertext, secret.Ciphertext) {
		t.Fatalf("changes = %+v", items)
	}

	maxRevision, err := repo.Secrets().MaxRevision(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if maxRevision < stored.Revision {
		t.Fatalf("max revision = %d, want at least %d", maxRevision, stored.Revision)
	}
}
