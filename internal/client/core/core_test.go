package core

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/client/store"
	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

type fakeUser struct {
	login   string
	hash    string
	salt    []byte
	key     []byte
	nonce   []byte
	refresh string
}

type fakeTransport struct {
	users    map[string]*fakeUser
	records  map[string]domain.Secret
	revision int64
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{users: make(map[string]*fakeUser), records: make(map[string]domain.Secret)}
}

func (f *fakeTransport) Register(_ context.Context, req domain.RegisterRequest) (domain.TokenPair, error) {
	if _, exists := f.users[req.Login]; exists {
		return domain.TokenPair{}, domain.ErrUserExists
	}
	f.users[req.Login] = &fakeUser{
		login: req.Login, hash: req.PasswordHash, salt: req.KDFSalt,
		key: req.WrappedKey, nonce: req.WrapNonce, refresh: "refresh-" + req.Login,
	}
	return domain.TokenPair{AccessToken: "access-" + req.Login, RefreshToken: "refresh-" + req.Login}, nil
}

func (f *fakeTransport) LoginHint(_ context.Context, login string) (domain.PasswordHint, error) {
	user, ok := f.users[login]
	if !ok {
		return domain.PasswordHint{}, domain.ErrInvalidCredentials
	}
	params, err := crypto.ParsePHC(user.hash)
	if err != nil {
		return domain.PasswordHint{}, err
	}
	return domain.PasswordHint{Salt: params.Salt, Memory: params.Memory, Time: params.Time, Threads: params.Threads}, nil
}

func (f *fakeTransport) Login(_ context.Context, creds domain.Credentials) (domain.LoginResult, error) {
	user, ok := f.users[creds.Login]
	if !ok || user.hash != creds.PasswordHash {
		return domain.LoginResult{}, domain.ErrInvalidCredentials
	}
	return domain.LoginResult{
		AccessToken: "access-" + user.login, RefreshToken: "refresh-" + user.login,
		PasswordHash: user.hash, KDFSalt: user.salt, WrappedKey: user.key, WrapNonce: user.nonce,
	}, nil
}

func (f *fakeTransport) Refresh(_ context.Context, token string) (domain.TokenPair, error) {
	for login, user := range f.users {
		if user.refresh == token {
			user.refresh = "refresh2-" + login
			return domain.TokenPair{AccessToken: "access2-" + login, RefreshToken: user.refresh}, nil
		}
	}
	return domain.TokenPair{}, domain.ErrUnauthorized
}

func (f *fakeTransport) Logout(_ context.Context, token string) error {
	for _, user := range f.users {
		if user.refresh == token {
			user.refresh = ""
			return nil
		}
	}
	return domain.ErrUnauthorized
}

func (f *fakeTransport) Push(_ context.Context, _ string, items []domain.Secret) (domain.PushResult, error) {
	result := domain.PushResult{Conflicts: make([]domain.Secret, 0)}
	for _, item := range items {
		stored, exists := f.records[item.ID]
		if exists && !incomingWins(item, stored) {
			result.Conflicts = append(result.Conflicts, stored)
			continue
		}
		f.revision++
		item.Revision = f.revision
		item.UpdatedAt = time.Now().UTC()
		f.records[item.ID] = item
	}
	result.Cursor = f.revision
	return result, nil
}

func (f *fakeTransport) Pull(_ context.Context, _ string, since int64, limit int) (domain.PullResult, error) {
	all := make([]domain.Secret, 0, len(f.records))
	for _, item := range f.records {
		if item.Revision > since {
			all = append(all, item)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Revision < all[j].Revision })
	if len(all) > limit {
		all = all[:limit]
	}
	result := domain.PullResult{Items: all, Cursor: since}
	for _, item := range all {
		if item.Revision > result.Cursor {
			result.Cursor = item.Revision
		}
	}
	return result, nil
}

func (f *fakeTransport) Close() error { return nil }

func incomingWins(incoming, stored domain.Secret) bool {
	if incoming.ClientUpdatedAt.Equal(stored.ClientUpdatedAt) {
		return incoming.ClientID > stored.ClientID
	}
	return incoming.ClientUpdatedAt.After(stored.ClientUpdatedAt)
}

func newTestCore(t *testing.T, remote *fakeTransport) *Core {
	t.Helper()
	local, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &Core{store: local, client: remote}
}

func TestCoreRegisterSyncAndLoginOnFreshDevice(t *testing.T) {
	ctx := context.Background()
	remote := newFakeTransport()
	first := newTestCore(t, remote)
	if err := first.Open("password"); err != nil {
		t.Fatal(err)
	}
	if !first.NeedsSetup() {
		t.Fatal("new client must need setup")
	}
	if err := first.Register(ctx, "alice", "password"); err != nil {
		t.Fatal(err)
	}
	entry, err := first.Put(ctx, domain.Payload{
		Kind: domain.KindCredential, Title: "mail",
		Login: "alice@example.com", Password: "hunter2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = first.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(remote.records) != 1 {
		t.Fatalf("got %d remote records, want 1", len(remote.records))
	}
	for _, secret := range remote.records {
		if len(secret.Ciphertext) == 0 || len(secret.Nonce) == 0 || secret.ClientID == "" {
			t.Fatalf("plaintext leaked to server: %+v", secret)
		}
	}

	second := newTestCore(t, remote)
	if err = second.Open("password"); err != nil {
		t.Fatal(err)
	}
	if err = second.Login(ctx, "alice", "password"); err != nil {
		t.Fatalf("fresh-device login: %v", err)
	}
	if err = second.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	entries := second.List()
	if len(entries) != 1 || entries[0].Payload.Password != "hunter2" {
		t.Fatalf("unexpected entries on second device: %+v", entries)
	}
	if entries[0].ID != entry.ID {
		t.Fatalf("entry ID changed: got %s, want %s", entries[0].ID, entry.ID)
	}

	if err = second.Delete(ctx, entry.ID); err != nil {
		t.Fatal(err)
	}
	if err = second.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err = first.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := first.List(); len(got) != 0 {
		t.Fatalf("tombstone was not applied: %+v", got)
	}
}

func TestCoreWrongPasswordCannotOpenVault(t *testing.T) {
	ctx := context.Background()
	remote := newFakeTransport()
	local, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := &Core{store: local, client: remote}
	if err = client.Open("password"); err != nil {
		t.Fatal(err)
	}
	if err = client.Register(ctx, "bob", "password"); err != nil {
		t.Fatal(err)
	}
	other := &Core{store: local, client: remote}
	if err = other.Open("wrong password"); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("got %v, want ErrInvalidCredentials", err)
	}
}

func TestCoreConfigIsValidated(t *testing.T) {
	cfg := config.DefaultClient()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Transport = "soap"
	if err := cfg.Validate(); err == nil {
		t.Fatal("unsupported transport must be rejected")
	}
}

func TestDirtySecretsCollectsEncryptionFailures(t *testing.T) {
	client := newTestCore(t, newFakeTransport())
	client.ensureMaps()
	client.state.Login = "alice"
	client.state.Entries["good"] = domain.Entry{ID: "good"}
	client.state.Entries["bad"] = domain.Entry{ID: "bad"}
	client.state.Dirty["good"] = true
	client.state.Dirty["bad"] = true

	items, failures, pruned := client.dirtySecrets(func(entry domain.Entry) (domain.Secret, error) {
		if entry.ID == "bad" {
			return domain.Secret{}, errors.New("encrypt failed")
		}
		return domain.Secret{ID: entry.ID}, nil
	})
	if pruned {
		t.Fatal("nothing should have been pruned")
	}
	if len(items) != 1 || items[0].ID != "good" {
		t.Fatalf("items = %+v, want only good", items)
	}
	if len(failures) != 1 || failures[0].ID != "bad" {
		t.Fatalf("failures = %+v, want only bad", failures)
	}
	if !client.state.Dirty["bad"] {
		t.Fatal("failed entry must stay dirty")
	}
}

func TestDirtySecretsPrunesMissingRecords(t *testing.T) {
	client := newTestCore(t, newFakeTransport())
	client.ensureMaps()
	client.state.Dirty["missing"] = true

	items, failures, pruned := client.dirtySecrets(client.encryptEntry)
	if !pruned {
		t.Fatal("stale dirty ID should be pruned")
	}
	if len(items) != 0 {
		t.Fatalf("items = %+v, want none", items)
	}
	if len(failures) != 1 || failures[0].ID != "missing" || !errors.Is(failures[0].Err, domain.ErrNotFound) {
		t.Fatalf("failures = %+v, want ErrNotFound for missing", failures)
	}
	if _, ok := client.state.Dirty["missing"]; ok {
		t.Fatal("stale dirty flag was not removed")
	}
}

func TestSyncSurfacesEncryptionFailureAndRetries(t *testing.T) {
	ctx := context.Background()
	remote := newFakeTransport()
	client := newTestCore(t, remote)
	if err := client.Open("password"); err != nil {
		t.Fatal(err)
	}
	if err := client.Register(ctx, "alice", "password"); err != nil {
		t.Fatal(err)
	}
	entry, err := client.Put(ctx, domain.Payload{
		Kind: domain.KindText, Title: "note", Text: "hello",
	})
	if err != nil {
		t.Fatal(err)
	}

	goodKey := append([]byte(nil), client.dataKey...)
	client.dataKey = []byte("not-a-valid-key")

	err = client.Sync(ctx)
	var incomplete *SyncIncompleteError
	if !errors.As(err, &incomplete) {
		t.Fatalf("Sync error = %v, want *SyncIncompleteError", err)
	}
	if len(incomplete.Failures) != 1 || incomplete.Failures[0].ID != entry.ID {
		t.Fatalf("failures = %+v, want entry %q", incomplete.Failures, entry.ID)
	}
	if !client.state.Dirty[entry.ID] {
		t.Fatal("failed entry must stay dirty")
	}
	if len(remote.records) != 0 {
		t.Fatalf("failed entry reached the server: %+v", remote.records)
	}

	client.dataKey = goodKey
	if err = client.Sync(ctx); err != nil {
		t.Fatalf("retry after key restore: %v", err)
	}
	if client.state.Dirty[entry.ID] {
		t.Fatal("dirty flag was not cleared after a successful sync")
	}
	if len(remote.records) != 1 {
		t.Fatalf("got %d remote records, want 1", len(remote.records))
	}
}
