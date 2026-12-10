// Package secretfmt defines the plaintext envelope and associated data used to
// encrypt and decrypt a single entry. The same format is shared by the CLI/TUI
// client and the browser client so a vault written by one can be read by the
// other.
package secretfmt

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/voidrunr/gophkeeper/internal/domain"
)

// Stored is the plaintext structure encrypted before it leaves the client.
type Stored struct {
	Payload   domain.Payload `json:"payload"`
	UpdatedAt time.Time      `json:"updated_at"`
	Deleted   bool           `json:"deleted,omitempty"`
}

// Encode marshals a stored entry into the canonical plaintext form.
func Encode(stored Stored) ([]byte, error) {
	return json.Marshal(stored)
}

// Decode parses a plaintext entry previously produced by Encode.
func Decode(plain []byte) (Stored, error) {
	var stored Stored
	if err := json.Unmarshal(plain, &stored); err != nil {
		return Stored{}, err
	}
	return stored, nil
}

// AAD returns the additional authenticated data that binds a ciphertext to its
// owner login and entry ID.
func AAD(login, id string) []byte {
	return []byte(fmt.Sprintf("gophkeeper:entry:v1\n%d:%s\n%d:%s", len(login), login, len(id), id))
}
