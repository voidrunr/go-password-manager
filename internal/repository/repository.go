// Package repository defines storage interfaces and the shared conflict rule
// used by both the in-memory and PostgreSQL implementations.
package repository

import (
	"context"
	"time"

	"github.com/voidrunr/gophkeeper/internal/domain"
)

// Users stores accounts by login.
type Users interface {
	// Create inserts a new account and must fail with domain.ErrUserExists on a duplicate login.
	Create(ctx context.Context, user *domain.User) error
	// GetByLogin returns the account with the given login or domain.ErrUserNotFound.
	GetByLogin(ctx context.Context, login string) (*domain.User, error)
}

// RefreshTokens stores hashed, rotatable refresh tokens.
type RefreshTokens interface {
	// Create persists a new token.
	Create(ctx context.Context, token *domain.RefreshToken) error
	// Get returns a token by its hash or domain.ErrInvalidToken.
	Get(ctx context.Context, hash string) (*domain.RefreshToken, error)
	// RevokeFamily revokes every token issued in the same rotation family.
	RevokeFamily(ctx context.Context, familyID string) error
	// Rotate atomically revokes oldHash and inserts next.
	Rotate(ctx context.Context, oldHash string, next *domain.RefreshToken) error
}

// Secrets stores encrypted records and assigns monotonic server revisions.
type Secrets interface {
	// Apply stores incoming if it wins the conflict and returns the effective
	// stored item plus whether the incoming item was applied.
	Apply(ctx context.Context, userID string, incoming domain.Secret) (domain.Secret, bool, error)
	// GetByID returns one record or domain.ErrNotFound.
	GetByID(ctx context.Context, userID, id string) (domain.Secret, error)
	// GetSince records with revision greater than since, ordered by revision.
	GetSince(ctx context.Context, userID string, since int64, limit int) ([]domain.Secret, error)
	// MaxRevision returns the largest revision for a user, or zero.
	MaxRevision(ctx context.Context, userID string) (int64, error)
}

// Newer reports whether incoming should replace current. The rule is
// last-write-wins by client timestamp; equal timestamps are broken by client
// ID, and a tombstone wins over a live record when everything else is equal.
func Newer(incoming, current domain.Secret) bool {
	if incoming.ClientUpdatedAt.After(current.ClientUpdatedAt) {
		return true
	}
	if incoming.ClientUpdatedAt.Before(current.ClientUpdatedAt) {
		return false
	}
	if incoming.ClientID > current.ClientID {
		return true
	}
	if incoming.ClientID < current.ClientID {
		return false
	}
	return incoming.Deleted && !current.Deleted
}

// normalize prevents a zero timestamp from being treated as far future/past
// differently across storage backends.
func normalize(t time.Time) time.Time {
	if t.IsZero() {
		return time.Unix(0, 0).UTC()
	}
	return t.UTC()
}

// Compare is Newer with UTC normalisation, used by the SQL implementation
// where timestamp precision can differ from the in-memory representation.
func Compare(incoming, current domain.Secret) bool {
	incoming.ClientUpdatedAt = normalize(incoming.ClientUpdatedAt)
	current.ClientUpdatedAt = normalize(current.ClientUpdatedAt)
	return Newer(incoming, current)
}
