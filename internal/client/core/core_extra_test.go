package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/client/store"
	"github.com/voidrunr/gophkeeper/internal/client/transport"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

const hotpSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func registeredCore(t *testing.T, remote transport.Client) *Core {
	t.Helper()
	local, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := &Core{store: local, client: remote}
	if err = client.Open("password"); err != nil {
		t.Fatal(err)
	}
	if err := client.Register(t.Context(), "alice", "password"); err != nil {
		t.Fatal(err)
	}
	return client
}

type scriptedTransport struct {
	*fakeTransport
	pushErrors    []error
	pullErrors    []error
	pullResults   []domain.PullResult
	pushConflicts []domain.Secret
	pushCursor    int64
	pushTokens    []string
	pullTokens    []string
	refreshTokens []string
	refreshError  error
}

func (s *scriptedTransport) Push(ctx context.Context, token string, items []domain.Secret) (domain.PushResult, error) {
	s.pushTokens = append(s.pushTokens, token)
	if len(s.pushErrors) > 0 {
		err := s.pushErrors[0]
		s.pushErrors = s.pushErrors[1:]
		if err != nil {
			return domain.PushResult{}, err
		}
	}
	if s.pushConflicts != nil {
		return domain.PushResult{Conflicts: s.pushConflicts, Cursor: s.pushCursor}, nil
	}
	return s.fakeTransport.Push(ctx, token, items)
}

func (s *scriptedTransport) Pull(ctx context.Context, token string, since int64, limit int) (domain.PullResult, error) {
	s.pullTokens = append(s.pullTokens, token)
	if len(s.pullErrors) > 0 {
		err := s.pullErrors[0]
		s.pullErrors = s.pullErrors[1:]
		if err != nil {
			return domain.PullResult{}, err
		}
	}
	if len(s.pullResults) > 0 {
		result := s.pullResults[0]
		s.pullResults = s.pullResults[1:]
		return result, nil
	}
	return s.fakeTransport.Pull(ctx, token, since, limit)
}

func (s *scriptedTransport) Refresh(_ context.Context, token string) (domain.TokenPair, error) {
	s.refreshTokens = append(s.refreshTokens, token)
	if s.refreshError != nil {
		return domain.TokenPair{}, s.refreshError
	}
	return domain.TokenPair{AccessToken: "access-refreshed", RefreshToken: "refresh-refreshed"}, nil
}

func TestCoreUpdateAndDelete(t *testing.T) {
	ctx := t.Context()
	client := registeredCore(t, newFakeTransport())
	entry, err := client.Put(ctx, domain.Payload{Kind: domain.KindText, Title: "note", Text: "before"})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := client.Update(ctx, entry.ID, domain.Payload{Kind: domain.KindText, Title: "note", Text: "after"})
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != entry.ID || updated.Payload.Text != "after" {
		t.Fatalf("unexpected update result: %+v", updated)
	}
	stored, err := client.Get(entry.ID)
	if err != nil || stored.Payload.Text != "after" {
		t.Fatalf("updated entry not stored: %+v, %v", stored, err)
	}
	if _, err = client.Update(ctx, "missing", domain.Payload{Kind: domain.KindText}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	if _, err = client.Update(ctx, entry.ID, domain.Payload{Kind: domain.SecretKind(0)}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
	if err = client.Delete(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	if err = client.Delete(ctx, entry.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Get(entry.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted entry is still visible: %v", err)
	}
	if entries := client.List(); len(entries) != 0 {
		t.Fatalf("deleted entry in list: %+v", entries)
	}
	if err = client.Sync(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestCoreOTPHOTPAndTOTP(t *testing.T) {
	ctx := t.Context()
	client := registeredCore(t, newFakeTransport())
	hotp, err := client.Put(ctx, domain.Payload{
		Kind: domain.KindOTP, Title: "counter",
		OTP: &domain.OTP{Secret: hotpSecret, Algorithm: crypto.AlgorithmSHA1, Digits: 6, Counter: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, err := client.OTP(hotp.ID)
	if err != nil || code != "755224" {
		t.Fatalf("first HOTP = %q, %v", code, err)
	}
	if client.state.Entries[hotp.ID].Payload.OTP.Counter != 1 || !client.state.Dirty[hotp.ID] {
		t.Fatal("HOTP counter was not advanced and persisted")
	}
	code, err = client.OTP(hotp.ID)
	if err != nil || code != "287082" {
		t.Fatalf("second HOTP = %q, %v", code, err)
	}

	totp, err := client.Put(ctx, domain.Payload{
		Kind: domain.KindOTP, Title: "time",
		OTP: &domain.OTP{Secret: hotpSecret, Algorithm: crypto.AlgorithmSHA1, Digits: 0, Period: 2_000_000_000},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, err = client.OTP(totp.ID)
	if err != nil || code != "755224" {
		t.Fatalf("TOTP = %q, %v", code, err)
	}
	if client.state.Entries[totp.ID].Payload.OTP.Counter != 0 {
		t.Fatal("TOTP must not advance the counter")
	}
}

func TestCoreOTPErrorPaths(t *testing.T) {
	ctx := t.Context()
	client := registeredCore(t, newFakeTransport())
	if _, err := client.OTP("missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	plain, err := client.Put(ctx, domain.Payload{Kind: domain.KindText, Title: "note"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.OTP(plain.ID); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
	cases := []struct {
		name string
		otp  *domain.OTP
	}{
		{"nil config", nil},
		{"bad secret", &domain.OTP{Secret: "not base32!", Digits: 6}},
		{"bad algorithm", &domain.OTP{Secret: hotpSecret, Digits: 6, Algorithm: "MD5"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := client.Put(ctx, domain.Payload{Kind: domain.KindOTP, Title: tc.name, OTP: tc.otp})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = client.OTP(entry.ID); err == nil {
				t.Fatal("expected an OTP error")
			}
		})
	}
}

func TestCoreLogoutPaths(t *testing.T) {
	ctx := t.Context()
	locked := newTestCore(t, newFakeTransport())
	if err := locked.Logout(ctx); !errors.Is(err, ErrLocked) {
		t.Fatalf("got %v, want ErrLocked", err)
	}

	remote := newFakeTransport()
	client := registeredCore(t, remote)
	client.state.RefreshToken = ""
	if err := client.Logout(ctx); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
	client.state.RefreshToken = "unknown-refresh"
	if err := client.Logout(ctx); err == nil {
		t.Fatal("invalid refresh token should fail logout")
	}
	if client.state.RefreshToken != "unknown-refresh" {
		t.Fatal("failed logout changed the refresh token")
	}
	client.state.RefreshToken = "refresh-alice"
	if err := client.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if client.state.AccessToken != "" || client.state.RefreshToken != "" {
		t.Fatalf("tokens were not cleared: %+v", client.state)
	}
	reloaded := &Core{store: client.store, client: remote}
	if err := reloaded.Open("password"); err != nil {
		t.Fatal(err)
	}
	if reloaded.state.RefreshToken != "" || reloaded.state.AccessToken != "" {
		t.Fatalf("logout was not saved: %+v", reloaded.state)
	}
}

func TestCoreSyncRefreshesAccessOnPush(t *testing.T) {
	remote := &scriptedTransport{fakeTransport: newFakeTransport()}
	client := registeredCore(t, remote)
	if _, err := client.Put(t.Context(), domain.Payload{Kind: domain.KindText, Title: "note"}); err != nil {
		t.Fatal(err)
	}
	remote.pushErrors = []error{domain.ErrUnauthorized, nil}
	if err := client.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(remote.pushTokens) != 2 || remote.pushTokens[0] != "access-alice" || remote.pushTokens[1] != "access-refreshed" {
		t.Fatalf("unexpected push tokens: %v", remote.pushTokens)
	}
	if len(remote.refreshTokens) != 1 || remote.refreshTokens[0] != "refresh-alice" {
		t.Fatalf("unexpected refresh calls: %v", remote.refreshTokens)
	}
	if len(remote.pullTokens) != 1 || remote.pullTokens[0] != "access-refreshed" {
		t.Fatalf("unexpected pull tokens: %v", remote.pullTokens)
	}
	if client.state.AccessToken != "access-refreshed" || client.state.RefreshToken != "refresh-refreshed" {
		t.Fatalf("rotated tokens were not saved: %+v", client.state)
	}
}

func TestCoreSyncRefreshesAccessOnPull(t *testing.T) {
	remote := &scriptedTransport{fakeTransport: newFakeTransport()}
	client := registeredCore(t, remote)
	remote.pullErrors = []error{domain.ErrUnauthorized, nil}
	if err := client.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(remote.pushTokens) != 0 {
		t.Fatalf("unexpected push calls: %v", remote.pushTokens)
	}
	if len(remote.pullTokens) != 2 || remote.pullTokens[0] != "access-alice" || remote.pullTokens[1] != "access-refreshed" {
		t.Fatalf("unexpected pull tokens: %v", remote.pullTokens)
	}
	if len(remote.refreshTokens) != 1 {
		t.Fatalf("unexpected refresh calls: %v", remote.refreshTokens)
	}
}

func TestCoreSyncRefreshFailure(t *testing.T) {
	remote := &scriptedTransport{fakeTransport: newFakeTransport()}
	client := registeredCore(t, remote)
	if _, err := client.Put(t.Context(), domain.Payload{Kind: domain.KindText, Title: "note"}); err != nil {
		t.Fatal(err)
	}
	remote.pushErrors = []error{domain.ErrUnauthorized}
	remote.refreshError = domain.ErrInvalidToken
	err := client.Sync(t.Context())
	if !errors.Is(err, domain.ErrUnauthorized) || !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("got %v, want both unauthorized and invalid token", err)
	}
	if len(remote.pushTokens) != 1 || len(remote.refreshTokens) != 1 {
		t.Fatalf("push retried after failed refresh: %v, %v", remote.pushTokens, remote.refreshTokens)
	}
	if client.state.AccessToken != "access-alice" || client.state.RefreshToken != "refresh-alice" {
		t.Fatalf("tokens changed after failed refresh: %+v", client.state)
	}
}

func TestCoreSyncTransportErrors(t *testing.T) {
	pushFailure := errors.New("push unavailable")
	pullFailure := errors.New("pull unavailable")
	cases := []struct {
		name   string
		remote *scriptedTransport
		want   error
	}{
		{"push", &scriptedTransport{fakeTransport: newFakeTransport(), pushErrors: []error{pushFailure}}, pushFailure},
		{"pull", &scriptedTransport{fakeTransport: newFakeTransport(), pullErrors: []error{pullFailure}}, pullFailure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := registeredCore(t, tc.remote)
			if tc.name == "push" {
				if _, err := client.Put(t.Context(), domain.Payload{Kind: domain.KindText}); err != nil {
					t.Fatal(err)
				}
			}
			if err := client.Sync(t.Context()); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestCoreSyncAppliesPushConflict(t *testing.T) {
	ctx := t.Context()
	remote := newFakeTransport()
	first := registeredCore(t, remote)
	entry, err := first.Put(ctx, domain.Payload{Kind: domain.KindText, Title: "remote", Text: "server wins"})
	if err != nil {
		t.Fatal(err)
	}
	if err = first.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	second := newTestCore(t, remote)
	if err = second.Open("password"); err != nil {
		t.Fatal(err)
	}
	if err = second.Login(ctx, "alice", "password"); err != nil {
		t.Fatal(err)
	}
	if err = second.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = second.Update(ctx, entry.ID, domain.Payload{Kind: domain.KindText, Title: "local", Text: "client loses"}); err != nil {
		t.Fatal(err)
	}
	stored := remote.records[entry.ID]
	stored.ClientUpdatedAt = time.Now().Add(time.Hour)
	remote.records[entry.ID] = stored
	if err = second.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := second.Get(entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Payload.Title != "remote" || got.Payload.Text != "server wins" {
		t.Fatalf("conflict was not applied: %+v", got)
	}
	if status := second.Status(); status.Dirty != 0 {
		t.Fatalf("dirty entries after conflict: %+v", status)
	}
}

func TestCoreSyncDecryptErrors(t *testing.T) {
	broken := domain.Secret{
		ID: "bad", Ciphertext: []byte("not encrypted"), Nonce: []byte("012345678901234567890123"),
		ClientUpdatedAt: time.UnixMilli(1).UTC(),
	}
	cases := []struct {
		name   string
		remote *scriptedTransport
	}{
		{"conflict", &scriptedTransport{fakeTransport: newFakeTransport(), pushConflicts: []domain.Secret{broken}, pushCursor: 1}},
		{"pull", &scriptedTransport{fakeTransport: newFakeTransport(), pullResults: []domain.PullResult{{Items: []domain.Secret{broken}, Cursor: 1}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := registeredCore(t, tc.remote)
			if tc.name == "conflict" {
				if _, err := client.Put(t.Context(), domain.Payload{Kind: domain.KindText}); err != nil {
					t.Fatal(err)
				}
			}
			err := client.Sync(t.Context())
			if err == nil || !strings.Contains(err.Error(), "decrypt secret") {
				t.Fatalf("got %v, want decrypt error", err)
			}
		})
	}
}

func TestCoreSyncPaginatesPull(t *testing.T) {
	firstPage := make([]domain.Secret, pullLimit)
	for i := range firstPage {
		firstPage[i] = domain.Secret{
			ID: fmt.Sprintf("id-%d", i), ClientUpdatedAt: time.UnixMilli(int64(i + 1)).UTC(),
		}
	}
	remote := &scriptedTransport{
		fakeTransport: newFakeTransport(),
		pullResults: []domain.PullResult{
			{Items: firstPage, Cursor: pullLimit},
			{Items: []domain.Secret{{ID: "last", ClientUpdatedAt: time.UnixMilli(pullLimit + 1).UTC()}}, Cursor: pullLimit + 1},
		},
	}
	client := registeredCore(t, remote)
	if err := client.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(remote.pullTokens) != 2 {
		t.Fatalf("pull called %d times, want 2", len(remote.pullTokens))
	}
	if client.state.Cursor != pullLimit+1 {
		t.Fatalf("cursor = %d, want %d", client.state.Cursor, pullLimit+1)
	}
	if entries := client.List(); len(entries) != pullLimit+1 {
		t.Fatalf("got %d entries, want %d", len(entries), pullLimit+1)
	}
}

func TestCoreSyncRequiresDataKey(t *testing.T) {
	client := newTestCore(t, newFakeTransport())
	if err := client.Sync(t.Context()); !errors.Is(err, ErrNoDataKey) {
		t.Fatalf("got %v, want ErrNoDataKey", err)
	}
	if err := client.Open("password"); err != nil {
		t.Fatal(err)
	}
	if err := client.Sync(t.Context()); !errors.Is(err, ErrNoDataKey) {
		t.Fatalf("got %v, want ErrNoDataKey", err)
	}
}

func TestCoreSyncSaveFailure(t *testing.T) {
	client := registeredCore(t, &scriptedTransport{fakeTransport: newFakeTransport()})
	if _, err := client.Put(t.Context(), domain.Payload{Kind: domain.KindText, Title: "note"}); err != nil {
		t.Fatal(err)
	}
	client.state.KDFSalt = nil
	if err := client.Sync(t.Context()); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
}

func TestCoreStatusAndClose(t *testing.T) {
	client := registeredCore(t, newFakeTransport())
	status := client.Status()
	if status.Login != "alice" || status.Entries != 0 || status.Dirty != 0 || status.VaultPath == "" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if client.VaultPath() != status.VaultPath {
		t.Fatalf("vault path = %q, want %q", client.VaultPath(), status.VaultPath)
	}
	if _, err := client.Put(t.Context(), domain.Payload{Kind: domain.KindText, Title: "note"}); err != nil {
		t.Fatal(err)
	}
	if status = client.Status(); status.Entries != 1 || status.Dirty != 1 {
		t.Fatalf("unexpected status after put: %+v", status)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (&Core{}).Close(); err != nil {
		t.Fatal(err)
	}
}
