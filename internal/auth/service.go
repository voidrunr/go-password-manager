package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/repository"
)

// RefreshTTL is the lifetime of a refresh token.
const RefreshTTL = 30 * 24 * time.Hour

// Service implements registration, login, token rotation and logout.
type Service struct {
	users  repository.Users
	tokens repository.RefreshTokens
	jwt    *JWTManager
	now    func() time.Time
}

// New returns an authentication service backed by the given repositories.
func New(users repository.Users, tokens repository.RefreshTokens, jwt *JWTManager) *Service {
	return &Service{users: users, tokens: tokens, jwt: jwt, now: time.Now}
}

// Register creates an account and returns an initial token pair.
func (s *Service) Register(ctx context.Context, req domain.RegisterRequest) (domain.TokenPair, error) {
	if strings.TrimSpace(req.Login) == "" || len(req.Login) > 256 ||
		!strings.HasPrefix(req.PasswordHash, "$argon2id$") ||
		len(req.KDFSalt) == 0 || len(req.WrappedKey) == 0 || len(req.WrapNonce) == 0 {
		return domain.TokenPair{}, fmt.Errorf("%w: malformed registration request", domain.ErrInvalidInput)
	}
	id, err := crypto.NewID()
	if err != nil {
		return domain.TokenPair{}, err
	}
	user := &domain.User{
		ID:           id,
		Login:        req.Login,
		PasswordHash: req.PasswordHash,
		KDFSalt:      req.KDFSalt,
		WrappedKey:   req.WrappedKey,
		WrapNonce:    req.WrapNonce,
	}
	if err = s.users.Create(ctx, user); err != nil {
		return domain.TokenPair{}, err
	}
	return s.issuePair(ctx, user.ID, "")
}

// PasswordHint returns the salt and cost parameters of the stored verifier so
// a new client can derive the same hash without revealing the password.
func (s *Service) PasswordHint(ctx context.Context, login string) (domain.PasswordHint, error) {
	user, err := s.users.GetByLogin(ctx, login)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			return domain.PasswordHint{}, domain.ErrInvalidCredentials
		}
		return domain.PasswordHint{}, err
	}
	params, err := crypto.ParsePHC(user.PasswordHash)
	if err != nil {
		return domain.PasswordHint{}, fmt.Errorf("stored password hash is invalid: %w", err)
	}
	return domain.PasswordHint{
		Salt: params.Salt, Memory: params.Memory, Time: params.Time, Threads: params.Threads,
	}, nil
}

// Login verifies the client-side password hash and returns tokens plus the
// wrapped key material needed to reconstruct the data key on the client.
func (s *Service) Login(ctx context.Context, creds domain.Credentials) (domain.LoginResult, error) {
	user, err := s.users.GetByLogin(ctx, creds.Login)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			return domain.LoginResult{}, domain.ErrInvalidCredentials
		}
		return domain.LoginResult{}, err
	}
	if subtle.ConstantTimeCompare([]byte(user.PasswordHash), []byte(creds.PasswordHash)) != 1 {
		return domain.LoginResult{}, domain.ErrInvalidCredentials
	}
	pair, err := s.issuePair(ctx, user.ID, "")
	if err != nil {
		return domain.LoginResult{}, err
	}
	return domain.LoginResult{
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		PasswordHash: user.PasswordHash,
		KDFSalt:      user.KDFSalt,
		WrappedKey:   user.WrappedKey,
		WrapNonce:    user.WrapNonce,
	}, nil
}

// Refresh rotates an existing refresh token. Reuse of an already revoked token
// revokes the entire family as a theft signal.
func (s *Service) Refresh(ctx context.Context, plain string) (domain.TokenPair, error) {
	old, err := s.tokens.Get(ctx, HashRefreshToken(plain))
	if err != nil {
		return domain.TokenPair{}, domain.ErrInvalidToken
	}
	if old.Revoked {
		if err = s.tokens.RevokeFamily(ctx, old.FamilyID); err != nil {
			return domain.TokenPair{}, err
		}
		return domain.TokenPair{}, domain.ErrInvalidToken
	}
	if s.now().After(old.ExpiresAt) {
		return domain.TokenPair{}, domain.ErrInvalidToken
	}
	return s.issuePair(ctx, old.UserID, old.FamilyID, old.Hash)
}

// Logout revokes every token in the family the given token belongs to.
func (s *Service) Logout(ctx context.Context, plain string) error {
	token, err := s.tokens.Get(ctx, HashRefreshToken(plain))
	if err != nil {
		return domain.ErrInvalidToken
	}
	return s.tokens.RevokeFamily(ctx, token.FamilyID)
}

// UserIDFromAccessToken validates an access token and returns its subject.
func (s *Service) UserIDFromAccessToken(raw string) (string, error) {
	return s.jwt.Parse(raw)
}

// issuePair issues a token pair, optionally reusing a rotation family. When
// oldHash is set the previous token is atomically revoked.
func (s *Service) issuePair(ctx context.Context, userID, family string, oldHash ...string) (domain.TokenPair, error) {
	access, err := s.jwt.Issue(userID)
	if err != nil {
		return domain.TokenPair{}, err
	}
	plain, hash, newFamily, err := NewRefreshToken()
	if err != nil {
		return domain.TokenPair{}, err
	}
	if family == "" {
		family = newFamily
	}
	token := &domain.RefreshToken{
		Hash:      hash,
		UserID:    userID,
		FamilyID:  family,
		ExpiresAt: s.now().Add(RefreshTTL),
	}
	if len(oldHash) == 1 {
		if err = s.tokens.Rotate(ctx, oldHash[0], token); err != nil {
			return domain.TokenPair{}, err
		}
	} else if err = s.tokens.Create(ctx, token); err != nil {
		return domain.TokenPair{}, err
	}
	return domain.TokenPair{AccessToken: access, RefreshToken: plain}, nil
}
