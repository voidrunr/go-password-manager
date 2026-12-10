// Package postgres implements the repository interfaces on top of PostgreSQL
// using database/sql and the pgx stdlib driver.
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/repository"
)

// Postgres is a repository backed by a PostgreSQL connection pool.
type Postgres struct {
	db *sql.DB
}

// New opens a pool, pings it and returns a ready-to-use repository.
func New(ctx context.Context, dsn string) (*Postgres, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err = db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return NewFromDB(db), nil
}

// NewFromDB wraps an existing pool, which is useful for tests and migrations.
func NewFromDB(db *sql.DB) *Postgres { return &Postgres{db: db} }

// DB exposes the pool so the migration runner can use the same connection.
func (p *Postgres) DB() *sql.DB { return p.db }

// Close closes the pool.
func (p *Postgres) Close() error { return p.db.Close() }

// Users exposes the account repository view.
func (p *Postgres) Users() repository.Users { return usersRepo{p} }

// Tokens exposes the refresh token repository view.
func (p *Postgres) Tokens() repository.RefreshTokens { return tokensRepo{p} }

// Secrets exposes the encrypted secret repository view.
func (p *Postgres) Secrets() repository.Secrets { return secretsRepo{p} }

const secretColumns = `id, ciphertext, nonce, client_updated_at, client_id, deleted, revision, updated_at`

type scanner interface {
	Scan(dest ...any) error
}

func scanSecret(row scanner) (domain.Secret, error) {
	var item domain.Secret
	if err := row.Scan(&item.ID, &item.Ciphertext, &item.Nonce, &item.ClientUpdatedAt,
		&item.ClientID, &item.Deleted, &item.Revision, &item.UpdatedAt); err != nil {
		return domain.Secret{}, err
	}
	return item, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

type usersRepo struct{ *Postgres }

// Create implements repository.Users.
func (r usersRepo) Create(ctx context.Context, user *domain.User) error {
	if user == nil || user.Login == "" {
		return domain.ErrInvalidInput
	}
	id, err := crypto.NewID()
	if err != nil {
		return err
	}
	if user.CreatedAt.IsZero() {
		user.CreatedAt = time.Now().UTC()
	}
	_, err = r.db.ExecContext(ctx, `INSERT INTO users
		(id, login, password_hash, kdf_salt, wrapped_key, wrap_nonce, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		id, user.Login, user.PasswordHash, user.KDFSalt, user.WrappedKey, user.WrapNonce, user.CreatedAt)
	if isUniqueViolation(err) {
		return domain.ErrUserExists
	}
	if err != nil {
		return fmt.Errorf("insert user: %w", err)
	}
	user.ID = id
	return nil
}

// GetByLogin implements repository.Users.
func (r usersRepo) GetByLogin(ctx context.Context, login string) (*domain.User, error) {
	var user domain.User
	err := r.db.QueryRowContext(ctx, `SELECT id, login, password_hash, kdf_salt, wrapped_key, wrap_nonce, created_at
		FROM users WHERE login = $1`, login).Scan(&user.ID, &user.Login, &user.PasswordHash,
		&user.KDFSalt, &user.WrappedKey, &user.WrapNonce, &user.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select user: %w", err)
	}
	return &user, nil
}

type tokensRepo struct{ *Postgres }

// Create implements repository.RefreshTokens.
func (r tokensRepo) Create(ctx context.Context, token *domain.RefreshToken) error {
	if token == nil || token.Hash == "" {
		return domain.ErrInvalidInput
	}
	_, err := r.db.ExecContext(ctx, `INSERT INTO refresh_tokens (hash, user_id, family_id, expires_at, revoked)
		VALUES ($1, $2, $3, $4, $5)`, token.Hash, token.UserID, token.FamilyID, token.ExpiresAt, token.Revoked)
	if err != nil {
		return fmt.Errorf("insert refresh token: %w", err)
	}
	return nil
}

// Get implements repository.RefreshTokens.
func (r tokensRepo) Get(ctx context.Context, hash string) (*domain.RefreshToken, error) {
	var token domain.RefreshToken
	err := r.db.QueryRowContext(ctx, `SELECT hash, user_id, family_id, expires_at, revoked
		FROM refresh_tokens WHERE hash = $1`, hash).Scan(&token.Hash, &token.UserID,
		&token.FamilyID, &token.ExpiresAt, &token.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidToken
	}
	if err != nil {
		return nil, fmt.Errorf("select refresh token: %w", err)
	}
	return &token, nil
}

// RevokeFamily implements repository.RefreshTokens.
func (r tokensRepo) RevokeFamily(ctx context.Context, familyID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked = true WHERE family_id = $1`, familyID)
	if err != nil {
		return fmt.Errorf("revoke token family: %w", err)
	}
	return nil
}

// Rotate implements repository.RefreshTokens.
func (r tokensRepo) Rotate(ctx context.Context, oldHash string, next *domain.RefreshToken) error {
	if next == nil || next.Hash == "" {
		return domain.ErrInvalidInput
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin rotation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `UPDATE refresh_tokens SET revoked = true WHERE hash = $1 AND revoked = false`, oldHash)
	if err != nil {
		return fmt.Errorf("revoke old token: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check revoked token: %w", err)
	}
	if affected != 1 {
		return domain.ErrInvalidToken
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO refresh_tokens (hash, user_id, family_id, expires_at, revoked)
		VALUES ($1, $2, $3, $4, false)`, next.Hash, next.UserID, next.FamilyID, next.ExpiresAt); err != nil {
		return fmt.Errorf("insert rotated token: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit rotation: %w", err)
	}
	return nil
}

type secretsRepo struct{ *Postgres }

// Apply implements repository.Secrets.
func (r secretsRepo) Apply(ctx context.Context, userID string, incoming domain.Secret) (domain.Secret, bool, error) {
	if userID == "" || incoming.ID == "" {
		return domain.Secret{}, false, domain.ErrInvalidInput
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Secret{}, false, fmt.Errorf("begin apply: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	current, err := scanSecret(tx.QueryRowContext(ctx, `SELECT `+secretColumns+`
		FROM secrets WHERE user_id = $1 AND id = $2 FOR UPDATE`, userID, incoming.ID))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		stored := incoming
		err = tx.QueryRowContext(ctx, `INSERT INTO secrets
			(id, user_id, ciphertext, nonce, client_updated_at, client_id, deleted, revision, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, nextval('secret_revision_seq'), now())
			RETURNING revision, updated_at`,
			incoming.ID, userID, incoming.Ciphertext, incoming.Nonce, incoming.ClientUpdatedAt,
			incoming.ClientID, incoming.Deleted).Scan(&stored.Revision, &stored.UpdatedAt)
		if err != nil {
			return domain.Secret{}, false, fmt.Errorf("insert secret: %w", err)
		}
		if err = tx.Commit(); err != nil {
			return domain.Secret{}, false, fmt.Errorf("commit apply: %w", err)
		}
		return stored, true, nil
	case err != nil:
		return domain.Secret{}, false, fmt.Errorf("select secret: %w", err)
	}
	if !repository.Compare(incoming, current) {
		if err = tx.Commit(); err != nil {
			return domain.Secret{}, false, fmt.Errorf("commit apply: %w", err)
		}
		return current, false, nil
	}
	stored := incoming
	err = tx.QueryRowContext(ctx, `UPDATE secrets SET ciphertext = $3, nonce = $4,
		client_updated_at = $5, client_id = $6, deleted = $7,
		revision = nextval('secret_revision_seq'), updated_at = now()
		WHERE user_id = $1 AND id = $2 RETURNING revision, updated_at`,
		userID, incoming.ID, incoming.Ciphertext, incoming.Nonce, incoming.ClientUpdatedAt,
		incoming.ClientID, incoming.Deleted).Scan(&stored.Revision, &stored.UpdatedAt)
	if err != nil {
		return domain.Secret{}, false, fmt.Errorf("update secret: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return domain.Secret{}, false, fmt.Errorf("commit apply: %w", err)
	}
	return stored, true, nil
}

// GetByID implements repository.Secrets.
func (r secretsRepo) GetByID(ctx context.Context, userID, id string) (domain.Secret, error) {
	item, err := scanSecret(r.db.QueryRowContext(ctx, `SELECT `+secretColumns+`
		FROM secrets WHERE user_id = $1 AND id = $2`, userID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Secret{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Secret{}, fmt.Errorf("select secret: %w", err)
	}
	return item, nil
}

// GetSince implements repository.Secrets.
func (r secretsRepo) GetSince(ctx context.Context, userID string, since int64, limit int) ([]domain.Secret, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+secretColumns+`
		FROM secrets WHERE user_id = $1 AND revision > $2 ORDER BY revision LIMIT $3`, userID, since, limit)
	if err != nil {
		return nil, fmt.Errorf("select changes: %w", err)
	}
	defer rows.Close()
	items := make([]domain.Secret, 0)
	for rows.Next() {
		item, err := scanSecret(rows)
		if err != nil {
			return nil, fmt.Errorf("scan change: %w", err)
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate changes: %w", err)
	}
	return items, nil
}

// MaxRevision implements repository.Secrets.
func (r secretsRepo) MaxRevision(ctx context.Context, userID string) (int64, error) {
	var revision int64
	if err := r.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision), 0) FROM secrets WHERE user_id = $1`, userID).Scan(&revision); err != nil {
		return 0, fmt.Errorf("select max revision: %w", err)
	}
	return revision, nil
}
