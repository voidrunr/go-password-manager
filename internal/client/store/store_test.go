package store_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/client/store"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

func TestStoreRoundTrip(t *testing.T) {
	const password = "correct horse battery staple"
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if s.Exists() {
		t.Fatal("new store must not contain a vault")
	}

	dataKey, err := crypto.NewDataKey()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := crypto.NewSalt(crypto.SaltSize)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, nonce, err := crypto.WrapKey(dataKey, crypto.DeriveKey(password, salt))
	if err != nil {
		t.Fatal(err)
	}
	state := store.State{
		ClientID: "client-1", Login: "alice", PasswordHash: "phc-string",
		AccessToken: "access", RefreshToken: "refresh", Cursor: 7,
		KDFSalt: salt, WrappedKey: wrapped, WrapNonce: nonce,
		Entries: map[string]domain.Entry{
			"secret-1": {
				ID: "secret-1",
				Payload: domain.Payload{
					Kind: domain.KindCredential, Title: "mail",
					Login: "alice@example.com", Password: "hunter2",
				},
				UpdatedAt: time.Unix(1_700_000_000, 0).UTC(),
			},
		},
	}
	if err = s.Save(state, dataKey); err != nil {
		t.Fatal(err)
	}
	if !s.Exists() {
		t.Fatal("vault file was not created")
	}

	loaded, keys, err := s.Load(password)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.Data, dataKey) {
		t.Fatal("data key did not survive the round trip")
	}
	if !bytes.Equal(keys.Wrapping, crypto.DeriveKey(password, salt)) {
		t.Fatal("wrapping key was not returned")
	}
	if loaded.Login != state.Login || loaded.AccessToken != state.AccessToken || loaded.Cursor != state.Cursor {
		t.Fatalf("unexpected loaded state: %+v", loaded)
	}
	entry, ok := loaded.Entries["secret-1"]
	if !ok || entry.Payload.Password != "hunter2" {
		t.Fatalf("unexpected entries: %+v", loaded.Entries)
	}

	if _, _, err = s.Load("wrong password"); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("wrong password: got %v, want ErrInvalidCredentials", err)
	}
}

func TestStoreRejectsTampering(t *testing.T) {
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := crypto.NewDataKey()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := crypto.NewSalt(crypto.SaltSize)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, nonce, err := crypto.WrapKey(dataKey, crypto.DeriveKey("pw", salt))
	if err != nil {
		t.Fatal(err)
	}
	state := store.State{KDFSalt: salt, WrappedKey: wrapped, WrapNonce: nonce, Entries: map[string]domain.Entry{}}
	if err = s.Save(state, dataKey); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]json.RawMessage
	if err = json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	var ciphertext []byte
	if err = json.Unmarshal(envelope["ciphertext"], &ciphertext); err != nil {
		t.Fatal(err)
	}
	ciphertext[0] ^= 0xff
	envelope["ciphertext"], err = json.Marshal(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	mutated, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(filepath.Dir(s.Path()), "vault.json"), mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Load("pw"); err == nil {
		t.Fatal("tampered vault must not load")
	}
}

func TestStoreMissingVaultReturnsFreshState(t *testing.T) {
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, keys, err := s.Load("pw")
	if err != nil {
		t.Fatal(err)
	}
	if keys.Data != nil || keys.Wrapping != nil {
		t.Fatal("missing vault must not return key material")
	}
	if state.ClientID == "" || state.Entries == nil {
		t.Fatalf("unexpected fresh state: %+v", state)
	}
	if err = s.Clear(); err != nil {
		t.Fatal(err)
	}
}
