// Package core holds client-side authentication, encryption and synchronisation
// logic. It never sends a plain password or a plain secret to the server.
package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/voidrunr/gophkeeper/internal/client/store"
	"github.com/voidrunr/gophkeeper/internal/client/transport"
	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/secretfmt"
)

var (
	// ErrLocked means Open has not loaded a vault into memory.
	ErrLocked = errors.New("client is locked: open the vault first")
	// ErrVaultExists prevents Register from overwriting an existing vault.
	ErrVaultExists = errors.New("a local vault already exists: use login instead")
	// ErrNoDataKey means the vault is open but has no data key yet.
	ErrNoDataKey = errors.New("vault has no data key: register or login first")
)

// SyncFailure describes one local entry that could not be prepared for sync.
type SyncFailure struct {
	ID  string
	Err error
}

// SyncIncompleteError reports entries that remained local, dirty flags stay\
// set, so the next Sync retries them.
type SyncIncompleteError struct {
	Failures []SyncFailure
}

func (e *SyncIncompleteError) Error() string {
	ids := make([]string, len(e.Failures))
	for i, failure := range e.Failures {
		ids[i] = failure.ID
	}
	return fmt.Sprintf("sync incomplete: %d entries could not be encrypted (%s)",
		len(e.Failures), strings.Join(ids, ", "))
}

// Unwrap exposes the underlying encryption errors.
func (e *SyncIncompleteError) Unwrap() []error {
	errs := make([]error, len(e.Failures))
	for i, failure := range e.Failures {
		errs[i] = failure.Err
	}
	return errs
}

const pullLimit = 100

// Core coordinates the local encrypted vault and the remote transport.
type Core struct {
	cfg         config.ClientConfig
	store       *store.Store
	client      transport.Client
	state       store.State
	dataKey     []byte
	wrappingKey []byte
	mounted     bool
}

// New builds a client with the configured transport and vault directory.
func New(cfg config.ClientConfig) (*Core, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	local, err := store.New(cfg.Dir)
	if err != nil {
		return nil, err
	}
	remote, err := transport.New(cfg)
	if err != nil {
		return nil, err
	}
	return &Core{cfg: cfg, store: local, client: remote}, nil
}

// Open loads and unlocks the vault with the user's password. A missing file is
// a valid empty state, which lets Register create the first vault.
func (c *Core) Open(password string) error {
	state, keys, err := c.store.Load(password)
	if err != nil {
		return err
	}
	c.state = state
	c.dataKey = keys.Data
	c.wrappingKey = keys.Wrapping
	c.mounted = true
	c.ensureMaps()
	return nil
}

// NeedsSetup reports whether this client has no local vault yet.
func (c *Core) NeedsSetup() bool { return !c.store.Exists() }

// VaultPath returns the encrypted vault file location.
func (c *Core) VaultPath() string { return c.store.Path() }

// Timeout returns the configured network-operation timeout.
func (c *Core) Timeout() time.Duration { return c.cfg.TimeoutOrDefault() }

// Register creates an account and writes the first encrypted vault.
func (c *Core) Register(ctx context.Context, login, password string) error {
	if !c.mounted {
		return ErrLocked
	}
	if c.store.Exists() {
		return ErrVaultExists
	}
	if login == "" || password == "" {
		return fmt.Errorf("%w: login and password are required", domain.ErrInvalidInput)
	}
	passwordHash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	dataKey, err := crypto.NewDataKey()
	if err != nil {
		return err
	}
	salt, err := crypto.NewSalt(crypto.SaltSize)
	if err != nil {
		return err
	}
	wrappingKey := crypto.DeriveKey(password, salt)
	wrapped, nonce, err := crypto.WrapKey(dataKey, wrappingKey)
	if err != nil {
		return err
	}
	pair, err := c.client.Register(ctx, domain.RegisterRequest{
		Login: login, PasswordHash: passwordHash, KDFSalt: salt, WrappedKey: wrapped, WrapNonce: nonce,
	})
	if err != nil {
		return err
	}
	c.state.Login = login
	c.state.PasswordHash = passwordHash
	c.state.AccessToken = pair.AccessToken
	c.state.RefreshToken = pair.RefreshToken
	c.state.KDFSalt = salt
	c.state.WrappedKey = wrapped
	c.state.WrapNonce = nonce
	c.state.Cursor = 0
	c.ensureMaps()
	c.dataKey = dataKey
	c.wrappingKey = wrappingKey
	return c.save()
}

// Login authenticates with a verifier derived from the password. On a device
// without a vault it first asks the server for the public Argon2id parameters.
func (c *Core) Login(ctx context.Context, login, password string) error {
	if !c.mounted {
		return ErrLocked
	}
	if login == "" {
		login = c.state.Login
	}
	if login == "" || password == "" {
		return fmt.Errorf("%w: login and password are required", domain.ErrInvalidInput)
	}
	verifier := c.state.PasswordHash
	if verifier == "" {
		hint, err := c.client.LoginHint(ctx, login)
		if err != nil {
			return err
		}
		verifier, err = crypto.HashPasswordWithParams(password, crypto.PHCParams{
			Memory: hint.Memory, Time: hint.Time, Threads: hint.Threads, Salt: hint.Salt,
		})
		if err != nil {
			return err
		}
	}
	result, err := c.client.Login(ctx, domain.Credentials{Login: login, PasswordHash: verifier})
	if err != nil {
		return err
	}
	wrappingKey := c.wrappingKey
	if len(wrappingKey) == 0 || !bytes.Equal(result.KDFSalt, c.state.KDFSalt) {
		wrappingKey = crypto.DeriveKey(password, result.KDFSalt)
	}
	dataKey, err := crypto.UnwrapKey(result.WrappedKey, result.WrapNonce, wrappingKey)
	if err != nil {
		return fmt.Errorf("unwrap data key: %w", domain.ErrInvalidCredentials)
	}
	if c.state.ClientID == "" {
		clientID, err := crypto.NewID()
		if err != nil {
			return err
		}
		c.state.ClientID = clientID
	}
	c.state.Login = login
	c.state.PasswordHash = result.PasswordHash
	c.state.AccessToken = result.AccessToken
	c.state.RefreshToken = result.RefreshToken
	c.state.KDFSalt = result.KDFSalt
	c.state.WrappedKey = result.WrappedKey
	c.state.WrapNonce = result.WrapNonce
	c.ensureMaps()
	c.dataKey = dataKey
	c.wrappingKey = wrappingKey
	return c.save()
}

// Logout revokes the refresh token family and clears local tokens. Entries stay
// on disk so the vault can be unlocked again offline.
func (c *Core) Logout(ctx context.Context) error {
	if !c.mounted {
		return ErrLocked
	}
	if c.state.RefreshToken == "" {
		return fmt.Errorf("%w: no refresh token", domain.ErrInvalidInput)
	}
	if err := c.client.Logout(ctx, c.state.RefreshToken); err != nil {
		return err
	}
	c.state.AccessToken = ""
	c.state.RefreshToken = ""
	return c.save()
}

// Put creates a new encrypted entry.
func (c *Core) Put(_ context.Context, payload domain.Payload) (domain.Entry, error) {
	id, err := crypto.NewID()
	if err != nil {
		return domain.Entry{}, err
	}
	return c.put(id, payload, time.Now().UTC())
}

// Update replaces an existing entry while keeping its ID.
func (c *Core) Update(_ context.Context, id string, payload domain.Payload) (domain.Entry, error) {
	if _, ok := c.state.Entries[id]; !ok {
		return domain.Entry{}, fmt.Errorf("%w: unknown secret %q", domain.ErrNotFound, id)
	}
	return c.put(id, payload, time.Now().UTC())
}

// Delete marks an entry as deleted and queues the tombstone for the next sync.
func (c *Core) Delete(_ context.Context, id string) error {
	if _, ok := c.state.Entries[id]; !ok {
		return fmt.Errorf("%w: unknown secret %q", domain.ErrNotFound, id)
	}
	entry := domain.Entry{
		ID: id, UpdatedAt: time.Now().UTC(), Deleted: true,
	}
	if err := c.storeEntry(entry); err != nil {
		return err
	}
	c.state.Dirty[id] = true
	return c.save()
}

// List returns non-deleted entries sorted by modification time, newest first.
func (c *Core) List() []domain.Entry {
	entries := make([]domain.Entry, 0, len(c.state.Entries))
	for _, entry := range c.state.Entries {
		if !entry.Deleted {
			entries = append(entries, entry)
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].UpdatedAt.Equal(entries[j].UpdatedAt) {
			return entries[i].ID < entries[j].ID
		}
		return entries[i].UpdatedAt.After(entries[j].UpdatedAt)
	})
	return entries
}

// Get returns one non-deleted entry by ID.
func (c *Core) Get(id string) (domain.Entry, error) {
	entry, ok := c.state.Entries[id]
	if !ok || entry.Deleted {
		return domain.Entry{}, fmt.Errorf("%w: unknown secret %q", domain.ErrNotFound, id)
	}
	return entry, nil
}

// Sync pushes dirty entries and pulls all remote changes.
func (c *Core) Sync(ctx context.Context) error {
	if !c.mounted || c.dataKey == nil {
		return ErrNoDataKey
	}
	pending, failures, pruned := c.dirtySecrets(c.encryptEntry)
	if pruned && len(pending) == 0 {
		if err := c.save(); err != nil {
			return err
		}
	}
	if len(pending) > 0 {
		var result domain.PushResult
		err := c.withAccess(ctx, func(token string) error {
			var err error
			result, err = c.client.Push(ctx, token, pending)
			return err
		})
		if err != nil {
			return err
		}
		for _, remote := range result.Conflicts {
			entry, err := c.decryptSecret(remote)
			if err != nil {
				return err
			}
			c.state.Entries[remote.ID] = entry
			delete(c.state.Dirty, remote.ID)
		}
		for _, item := range pending {
			delete(c.state.Dirty, item.ID)
		}
		c.state.Cursor = max(c.state.Cursor, result.Cursor)
		if err = c.save(); err != nil {
			return err
		}
	}
	for {
		var result domain.PullResult
		since := c.state.Cursor
		err := c.withAccess(ctx, func(token string) error {
			var err error
			result, err = c.client.Pull(ctx, token, since, pullLimit)
			return err
		})
		if err != nil {
			return err
		}
		for _, remote := range result.Items {
			if err = c.applyRemote(remote); err != nil {
				return err
			}
		}
		c.state.Cursor = max(c.state.Cursor, result.Cursor)
		if len(result.Items) > 0 || result.Cursor != since {
			if err = c.save(); err != nil {
				return err
			}
		}
		if len(result.Items) < pullLimit || result.Cursor <= since {
			break
		}
	}
	if len(failures) > 0 {
		return &SyncIncompleteError{Failures: failures}
	}
	return nil
}

// OTP generates a code for an OTP entry. HOTP advances and persists the
// counter so the same code is never produced twice.
func (c *Core) OTP(id string) (string, error) {
	entry, err := c.Get(id)
	if err != nil {
		return "", err
	}
	if entry.Payload.Kind != domain.KindOTP || entry.Payload.OTP == nil {
		return "", fmt.Errorf("%w: secret %q is not an OTP entry", domain.ErrInvalidInput, id)
	}
	raw, err := crypto.DecodeBase32(entry.Payload.OTP.Secret)
	if err != nil {
		return "", err
	}
	digits := entry.Payload.OTP.Digits
	if digits == 0 {
		digits = 6
	}
	algorithm := entry.Payload.OTP.Algorithm
	if entry.Payload.OTP.Period > 0 {
		return crypto.TOTP(raw, time.Now().UTC(), entry.Payload.OTP.Period, digits, algorithm)
	}
	code, err := crypto.HOTP(raw, entry.Payload.OTP.Counter, digits, algorithm)
	if err != nil {
		return "", err
	}
	entry.Payload.OTP.Counter++
	c.state.Entries[id] = entry
	c.state.Dirty[id] = true
	return code, c.save()
}

// Status is a small read-only summary used by the CLI and TUI.
type Status struct {
	Login     string
	Entries   int
	Dirty     int
	Cursor    int64
	VaultPath string
}

// Status returns the current vault summary.
func (c *Core) Status() Status {
	return Status{
		Login: c.state.Login, Entries: len(c.List()),
		Dirty: len(c.state.Dirty), Cursor: c.state.Cursor, VaultPath: c.store.Path(),
	}
}

// Close releases the transport connection and wipes key material.
func (c *Core) Close() error {
	clear(c.dataKey)
	clear(c.wrappingKey)
	c.dataKey = nil
	c.wrappingKey = nil
	c.mounted = false
	if c.client == nil {
		return nil
	}
	return c.client.Close()
}

func (c *Core) put(id string, payload domain.Payload, updatedAt time.Time) (domain.Entry, error) {
	if !c.mounted || c.dataKey == nil {
		return domain.Entry{}, ErrNoDataKey
	}
	if payload.Kind.String() == "unknown" {
		return domain.Entry{}, fmt.Errorf("%w: unknown secret kind", domain.ErrInvalidInput)
	}
	entry := domain.Entry{ID: id, Payload: payload, UpdatedAt: updatedAt}
	if err := c.storeEntry(entry); err != nil {
		return domain.Entry{}, err
	}
	c.state.Dirty[id] = true
	return entry, c.save()
}

func (c *Core) storeEntry(entry domain.Entry) error {
	c.ensureMaps()
	c.state.Entries[entry.ID] = entry
	return nil
}

func (c *Core) encryptEntry(entry domain.Entry) (domain.Secret, error) {
	plain, err := secretfmt.Encode(secretfmt.Stored{
		Payload: entry.Payload, UpdatedAt: entry.UpdatedAt, Deleted: entry.Deleted,
	})
	if err != nil {
		return domain.Secret{}, err
	}
	ciphertext, nonce, err := crypto.Encrypt(c.dataKey, secretfmt.AAD(c.state.Login, entry.ID), plain)
	if err != nil {
		return domain.Secret{}, err
	}
	return domain.Secret{
		ID: entry.ID, Ciphertext: ciphertext, Nonce: nonce,
		ClientUpdatedAt: entry.UpdatedAt, ClientID: c.state.ClientID, Deleted: entry.Deleted,
	}, nil
}

func (c *Core) decryptSecret(remote domain.Secret) (domain.Entry, error) {
	if len(remote.Ciphertext) == 0 {
		return domain.Entry{
			ID: remote.ID, Deleted: remote.Deleted, UpdatedAt: remote.ClientUpdatedAt,
		}, nil
	}
	plain, err := crypto.Decrypt(c.dataKey, secretfmt.AAD(c.state.Login, remote.ID), remote.Ciphertext, remote.Nonce)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("decrypt secret %q: %w", remote.ID, err)
	}
	stored, err := secretfmt.Decode(plain)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("decode secret %q: %w", remote.ID, err)
	}
	if stored.UpdatedAt.IsZero() {
		stored.UpdatedAt = remote.ClientUpdatedAt
	}
	return domain.Entry{
		ID: remote.ID, Payload: stored.Payload,
		UpdatedAt: stored.UpdatedAt, Deleted: stored.Deleted,
	}, nil
}

func (c *Core) applyRemote(remote domain.Secret) error {
	entry, err := c.decryptSecret(remote)
	if err != nil {
		return err
	}
	if local, ok := c.state.Entries[remote.ID]; ok && c.state.Dirty[remote.ID] {
		if local.UpdatedAt.After(entry.UpdatedAt) {
			return nil
		}
	}
	c.state.Entries[remote.ID] = entry
	delete(c.state.Dirty, remote.ID)
	return nil
}

func (c *Core) dirtySecrets(encrypt func(domain.Entry) (domain.Secret, error)) ([]domain.Secret, []SyncFailure, bool) {
	ids := make([]string, 0, len(c.state.Dirty))
	for id, dirty := range c.state.Dirty {
		if dirty {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	items := make([]domain.Secret, 0, len(ids))
	failures := make([]SyncFailure, 0)
	pruned := false
	for _, id := range ids {
		entry, ok := c.state.Entries[id]
		if !ok {
			delete(c.state.Dirty, id)
			pruned = true
			failures = append(failures, SyncFailure{
				ID:  id,
				Err: fmt.Errorf("%w: dirty entry %q has no local record", domain.ErrNotFound, id),
			})
			continue
		}
		secret, err := encrypt(entry)
		if err != nil {
			failures = append(failures, SyncFailure{ID: id, Err: err})
			continue
		}
		items = append(items, secret)
	}
	return items, failures, pruned
}

func (c *Core) withAccess(ctx context.Context, call func(string) error) error {
	err := call(c.state.AccessToken)
	if !errors.Is(err, domain.ErrUnauthorized) {
		return err
	}
	pair, refreshErr := c.client.Refresh(ctx, c.state.RefreshToken)
	if refreshErr != nil {
		return errors.Join(err, refreshErr)
	}
	c.state.AccessToken = pair.AccessToken
	c.state.RefreshToken = pair.RefreshToken
	if err = call(c.state.AccessToken); err != nil {
		return err
	}
	return c.save()
}

func (c *Core) ensureMaps() {
	if c.state.Entries == nil {
		c.state.Entries = make(map[string]domain.Entry)
	}
	if c.state.Dirty == nil {
		c.state.Dirty = make(map[string]bool)
	}
}

func (c *Core) save() error {
	if !c.mounted {
		return ErrLocked
	}
	return c.store.Save(c.state, c.dataKey)
}
