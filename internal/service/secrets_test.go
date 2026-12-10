package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/repository/memory"
)

func TestPushPull(t *testing.T) {
	store := memory.New()
	svc := NewSecrets(store.Secrets())
	ctx := context.Background()
	now := time.Now().UTC()
	items := []domain.Secret{
		{ID: "a", Ciphertext: []byte("c1"), Nonce: []byte("n"), ClientUpdatedAt: now, ClientID: "client"},
		{ID: "b", Ciphertext: []byte("c2"), Nonce: []byte("n"), ClientUpdatedAt: now, ClientID: "client"},
	}
	result, err := svc.Push(ctx, "u", items)
	if err != nil || len(result.Conflicts) != 0 || result.Cursor != 2 {
		t.Fatalf("push: %v %#v", err, result)
	}
	loser := items[0]
	loser.ClientUpdatedAt = now.Add(-time.Hour)
	loser.Ciphertext = []byte("old")
	result, err = svc.Push(ctx, "u", []domain.Secret{loser})
	if err != nil || len(result.Conflicts) != 1 || string(result.Conflicts[0].Ciphertext) != "c1" {
		t.Fatalf("conflict: %v %#v", err, result)
	}
	pull, err := svc.Pull(ctx, "u", 0, 1)
	if err != nil || len(pull.Items) != 1 || pull.Cursor != 1 {
		t.Fatalf("first page: %v %#v", err, pull)
	}
	pull, err = svc.Pull(ctx, "u", pull.Cursor, 10)
	if err != nil || len(pull.Items) != 1 || pull.Cursor != 2 {
		t.Fatalf("second page: %v %#v", err, pull)
	}
	pull, err = svc.Pull(ctx, "u", 2, 10)
	if err != nil || len(pull.Items) != 0 || pull.Cursor != 2 {
		t.Fatalf("empty page: %v %#v", err, pull)
	}
}

func TestPushValidation(t *testing.T) {
	svc := NewSecrets(memory.New().Secrets())
	ctx := context.Background()
	invalid := []domain.Secret{
		{},
		{ID: "a", ClientID: "c", Ciphertext: []byte("x"), Nonce: []byte("n"), ClientUpdatedAt: time.Now().Add(time.Hour)},
		{ID: "a", ClientUpdatedAt: time.Now(), Deleted: true},
	}
	for _, item := range invalid {
		if _, err := svc.Push(ctx, "u", []domain.Secret{item}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("got %v, want ErrInvalidInput for %#v", err, item)
		}
	}
	if _, err := svc.Push(ctx, "", []domain.Secret{{ID: "a", ClientID: "c", Ciphertext: []byte("x"), Nonce: []byte("n"), ClientUpdatedAt: time.Now()}}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
}
