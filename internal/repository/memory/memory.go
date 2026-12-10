// Package memory provides an in-memory implementation of every repository
// interface. It is intended for unit tests and local development without a
// database. All methods are safe for concurrent use.
package memory

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/repository"
)

// Memory holds all state behind a single mutex.
type Memory struct {
	mu       sync.RWMutex
	users    map[string]domain.User
	tokens   map[string]domain.RefreshToken
	secrets  map[string]map[string]domain.Secret
	revision int64
	now      func() time.Time
}

// New returns an empty store using time.Now as its clock.
func New() *Memory { return NewWithClock(time.Now) }

// NewWithClock returns an empty store with an injectable clock.
func NewWithClock(now func() time.Time) *Memory {
	if now == nil {
		now = time.Now
	}
	return &Memory{
		users:   make(map[string]domain.User),
		tokens:  make(map[string]domain.RefreshToken),
		secrets: make(map[string]map[string]domain.Secret),
		now:     now,
	}
}

// Users exposes the account repository view of the store.
func (m *Memory) Users() repository.Users { return usersRepo{m} }

// Tokens exposes the refresh token repository view of the store.
func (m *Memory) Tokens() repository.RefreshTokens { return tokensRepo{m} }

// Secrets exposes the encrypted secret repository view of the store.
func (m *Memory) Secrets() repository.Secrets { return secretsRepo{m} }

type usersRepo struct{ *Memory }

// Create implements repository.Users.
func (r usersRepo) Create(_ context.Context, user *domain.User) error {
	if user == nil || user.Login == "" {
		return domain.ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.users[user.Login]; exists {
		return domain.ErrUserExists
	}
	stored := *user
	if stored.ID == "" {
		var err error
		stored.ID, err = crypto.NewID()
		if err != nil {
			return err
		}
	}
	stored.CreatedAt = r.now().UTC()
	r.users[user.Login] = stored
	user.ID = stored.ID
	user.CreatedAt = stored.CreatedAt
	return nil
}

// GetByLogin implements repository.Users.
func (r usersRepo) GetByLogin(_ context.Context, login string) (*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	user, exists := r.users[login]
	if !exists {
		return nil, domain.ErrUserNotFound
	}
	return &user, nil
}

type tokensRepo struct{ *Memory }

// Create implements repository.RefreshTokens.
func (r tokensRepo) Create(_ context.Context, token *domain.RefreshToken) error {
	if token == nil || token.Hash == "" {
		return domain.ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	stored := *token
	r.tokens[stored.Hash] = stored
	return nil
}

// Get implements repository.RefreshTokens.
func (r tokensRepo) Get(_ context.Context, hash string) (*domain.RefreshToken, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	token, exists := r.tokens[hash]
	if !exists {
		return nil, domain.ErrInvalidToken
	}
	return &token, nil
}

// RevokeFamily implements repository.RefreshTokens.
func (r tokensRepo) RevokeFamily(_ context.Context, familyID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for hash, token := range r.tokens {
		if token.FamilyID == familyID {
			token.Revoked = true
			r.tokens[hash] = token
		}
	}
	return nil
}

// Rotate implements repository.RefreshTokens.
func (r tokensRepo) Rotate(_ context.Context, oldHash string, next *domain.RefreshToken) error {
	if next == nil || next.Hash == "" {
		return domain.ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old, exists := r.tokens[oldHash]
	if !exists || old.Revoked {
		return domain.ErrInvalidToken
	}
	old.Revoked = true
	r.tokens[oldHash] = old
	r.tokens[next.Hash] = *next
	return nil
}

type secretsRepo struct{ *Memory }

// Apply implements repository.Secrets.
func (r secretsRepo) Apply(_ context.Context, userID string, incoming domain.Secret) (domain.Secret, bool, error) {
	if userID == "" || incoming.ID == "" {
		return domain.Secret{}, false, domain.ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.secrets[userID] == nil {
		r.secrets[userID] = make(map[string]domain.Secret)
	}
	current, exists := r.secrets[userID][incoming.ID]
	if exists && !repository.Compare(incoming, current) {
		return current, false, nil
	}
	r.revision++
	stored := incoming
	stored.Revision = r.revision
	stored.UpdatedAt = r.now().UTC()
	r.secrets[userID][incoming.ID] = stored
	return stored, true, nil
}

// GetByID implements repository.Secrets.
func (r secretsRepo) GetByID(_ context.Context, userID, id string) (domain.Secret, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	item, exists := r.secrets[userID][id]
	if !exists {
		return domain.Secret{}, domain.ErrNotFound
	}
	return item, nil
}

// GetSince implements repository.Secrets.
func (r secretsRepo) GetSince(_ context.Context, userID string, since int64, limit int) ([]domain.Secret, error) {
	if limit <= 0 {
		limit = 100
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	items := make([]domain.Secret, 0, len(r.secrets[userID]))
	for _, item := range r.secrets[userID] {
		if item.Revision > since {
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Revision < items[j].Revision })
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

// MaxRevision implements repository.Secrets.
func (r secretsRepo) MaxRevision(_ context.Context, userID string) (int64, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var max int64
	for _, item := range r.secrets[userID] {
		if item.Revision > max {
			max = item.Revision
		}
	}
	return max, nil
}
