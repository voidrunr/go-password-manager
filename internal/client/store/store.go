// Package store persists the local vault. Every field that can reveal a secret
// is encrypted with the user's data key before it reaches disk.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

const vaultVersion = 1

var vaultAAD = []byte("gophkeeper:vault:v1")

// State is the decrypted local vault held in memory by the client core.
type State struct {
	ClientID     string
	Login        string
	PasswordHash string
	AccessToken  string
	RefreshToken string
	KDFSalt      []byte
	WrappedKey   []byte
	WrapNonce    []byte
	Cursor       int64
	Entries      map[string]domain.Entry
	Dirty        map[string]bool
}

// Keys holds the key material unlocked from a vault.
type Keys struct {
	Data     []byte
	Wrapping []byte
}

// Store reads and writes one encrypted vault file under a private directory.
type Store struct {
	path string
}

// vaultFile is the on-disk envelope. Ciphertext holds the JSON-encoded State
// minus the key material needed to unlock it.
type vaultFile struct {
	Version    int    `json:"version"`
	KDFSalt    []byte `json:"kdf_salt"`
	WrappedKey []byte `json:"wrapped_key"`
	WrapNonce  []byte `json:"wrap_nonce"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// New creates the vault directory if needed and returns a store for it.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create client directory: %w", err)
	}
	return &Store{path: filepath.Join(dir, "vault.json")}, nil
}

// Exists reports whether a vault file has been written.
func (s *Store) Exists() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

// Path returns the vault file location, useful for diagnostics.
func (s *Store) Path() string { return s.path }

// Load decrypts the vault with the password and returns the state plus the data
// key and the password-derived wrapping key. A missing file is not an error: the
// caller gets a fresh state with a new client ID and empty key material.
func (s *Store) Load(password string) (State, Keys, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		clientID, err := crypto.NewID()
		if err != nil {
			return State{}, Keys{}, err
		}
		return State{
			ClientID: clientID,
			Entries:  make(map[string]domain.Entry),
			Dirty:    make(map[string]bool),
		}, Keys{}, nil
	}
	if err != nil {
		return State{}, Keys{}, fmt.Errorf("read vault: %w", err)
	}
	var envelope vaultFile
	if err = json.Unmarshal(raw, &envelope); err != nil {
		return State{}, Keys{}, fmt.Errorf("decode vault: %w", err)
	}
	if envelope.Version != vaultVersion {
		return State{}, Keys{}, fmt.Errorf("unsupported vault version %d", envelope.Version)
	}
	wrappingKey := crypto.DeriveKey(password, envelope.KDFSalt)
	dataKey, err := crypto.UnwrapKey(envelope.WrappedKey, envelope.WrapNonce, wrappingKey)
	if err != nil {
		return State{}, Keys{}, fmt.Errorf("unlock vault: %w", domain.ErrInvalidCredentials)
	}
	plain, err := crypto.Decrypt(dataKey, vaultAAD, envelope.Ciphertext, envelope.Nonce)
	if err != nil {
		return State{}, Keys{}, fmt.Errorf("decrypt vault: %w", err)
	}
	var state State
	if err = json.Unmarshal(plain, &state); err != nil {
		return State{}, Keys{}, fmt.Errorf("decode vault state: %w", err)
	}
	if state.Entries == nil {
		state.Entries = make(map[string]domain.Entry)
	}
	if state.Dirty == nil {
		state.Dirty = make(map[string]bool)
	}
	state.KDFSalt = envelope.KDFSalt
	state.WrappedKey = envelope.WrappedKey
	state.WrapNonce = envelope.WrapNonce
	return state, Keys{Data: dataKey, Wrapping: wrappingKey}, nil
}

// Save encrypts and atomically replaces the vault file. The wrapping key is
// already embedded in state, so Save only needs the data key.
func (s *Store) Save(state State, dataKey []byte) error {
	if len(state.KDFSalt) == 0 || len(state.WrappedKey) == 0 || len(state.WrapNonce) == 0 {
		return fmt.Errorf("%w: missing key material", domain.ErrInvalidInput)
	}
	plain, err := json.Marshal(state)
	if err != nil {
		return err
	}
	ciphertext, nonce, err := crypto.Encrypt(dataKey, vaultAAD, plain)
	if err != nil {
		return err
	}
	envelope := vaultFile{
		Version: vaultVersion,
		KDFSalt: state.KDFSalt, WrappedKey: state.WrappedKey, WrapNonce: state.WrapNonce,
		Ciphertext: ciphertext, Nonce: nonce,
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	temporary := s.path + ".tmp"
	if err = os.WriteFile(temporary, raw, 0o600); err != nil {
		return fmt.Errorf("write vault: %w", err)
	}
	if err = os.Rename(temporary, s.path); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("replace vault: %w", err)
	}
	return nil
}

// Clear removes the vault file.
func (s *Store) Clear() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
