// Package service contains transport-independent business logic.
package service

import (
	"context"
	"fmt"
	"time"

	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/repository"
)

// Secrets implements encrypted secret storage and synchronisation.
type Secrets struct {
	secrets repository.Secrets
}

// NewSecrets returns a secrets service backed by the given repository.
func NewSecrets(secrets repository.Secrets) *Secrets {
	return &Secrets{secrets: secrets}
}

// Push applies client changes in order and returns the server versions of any
// items that lost a conflict, together with the current global cursor.
func (s *Secrets) Push(ctx context.Context, userID string, items []domain.Secret) (domain.PushResult, error) {
	result := domain.PushResult{Conflicts: make([]domain.Secret, 0)}
	for _, item := range items {
		if err := validate(userID, item); err != nil {
			return domain.PushResult{}, err
		}
		stored, applied, err := s.secrets.Apply(ctx, userID, item)
		if err != nil {
			return domain.PushResult{}, err
		}
		if !applied {
			result.Conflicts = append(result.Conflicts, stored)
		}
	}
	cursor, err := s.secrets.MaxRevision(ctx, userID)
	if err != nil {
		return domain.PushResult{}, err
	}
	result.Cursor = cursor
	return result, nil
}

// Pull returns at most limit changes after since in revision order. The
// returned cursor never skips unread items when a limit truncates the batch.
func (s *Secrets) Pull(ctx context.Context, userID string, since int64, limit int) (domain.PullResult, error) {
	items, err := s.secrets.GetSince(ctx, userID, since, limit)
	if err != nil {
		return domain.PullResult{}, err
	}
	cursor := since
	for _, item := range items {
		if item.Revision > cursor {
			cursor = item.Revision
		}
	}
	return domain.PullResult{Items: items, Cursor: cursor}, nil
}

// validate rejects malformed client input before it reaches storage.
func validate(userID string, item domain.Secret) error {
	if userID == "" || item.ID == "" || item.ClientID == "" {
		return fmt.Errorf("%w: missing user, secret or client ID", domain.ErrInvalidInput)
	}
	if !item.Deleted && (len(item.Ciphertext) == 0 || len(item.Nonce) == 0) {
		return fmt.Errorf("%w: empty ciphertext or nonce", domain.ErrInvalidInput)
	}
	if item.ClientUpdatedAt.After(time.Now().Add(5 * time.Minute)) {
		return fmt.Errorf("%w: client timestamp is in the future", domain.ErrInvalidInput)
	}
	return nil
}
