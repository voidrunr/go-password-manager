package domain

import (
	"encoding/json"
	"fmt"
	"time"
)

// SecretKind identifies the typed payload stored inside an encrypted secret.
type SecretKind uint8

const (
	// KindCredential is a login/password pair.
	KindCredential SecretKind = iota + 1
	// KindText is an arbitrary text note.
	KindText
	// KindBinary is an arbitrary byte blob.
	KindBinary
	// KindCard is a bank card record.
	KindCard
	// KindOTP is a one-time-password token (TOTP or HOTP).
	KindOTP
)

// String returns the stable lowercase name of the kind used by the CLI and JSON API.
func (k SecretKind) String() string {
	switch k {
	case KindCredential:
		return "credential"
	case KindText:
		return "text"
	case KindBinary:
		return "binary"
	case KindCard:
		return "card"
	case KindOTP:
		return "otp"
	default:
		return "unknown"
	}
}

// ParseSecretKind converts a lowercase kind name into a SecretKind.
func ParseSecretKind(name string) (SecretKind, error) {
	switch name {
	case "credential":
		return KindCredential, nil
	case "text":
		return KindText, nil
	case "binary":
		return KindBinary, nil
	case "card":
		return KindCard, nil
	case "otp":
		return KindOTP, nil
	default:
		return 0, fmt.Errorf("unknown secret kind %q", name)
	}
}

// MarshalJSON encodes the kind as its lowercase name.
func (k SecretKind) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

// UnmarshalJSON decodes a kind previously written by MarshalJSON.
func (k *SecretKind) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return err
	}
	if name == "unknown" {
		*k = 0
		return nil
	}
	parsed, err := ParseSecretKind(name)
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

// Card holds bank card details. The PAN is kept as a string so leading zeroes survive.
type Card struct {
	Number   string `json:"number"`
	Holder   string `json:"holder"`
	Expiry   string `json:"expiry"`
	CVV      string `json:"cvv"`
	BankName string `json:"bank_name,omitempty"`
}

// OTP holds the parameters needed to generate one-time passwords locally.
type OTP struct {
	Secret    string `json:"secret"`
	Algorithm string `json:"algorithm,omitempty"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period,omitempty"`
	Counter   uint64 `json:"counter,omitempty"`
}

// Payload is the plaintext structure encrypted before it leaves the client.
// Only the fields relevant to Kind are populated.
type Payload struct {
	Kind     SecretKind `json:"kind"`
	Title    string     `json:"title"`
	Metadata string     `json:"metadata,omitempty"`
	Login    string     `json:"login,omitempty"`
	Password string     `json:"password,omitempty"`
	Text     string     `json:"text,omitempty"`
	Binary   []byte     `json:"binary,omitempty"`
	Card     *Card      `json:"card,omitempty"`
	OTP      *OTP       `json:"otp,omitempty"`
}

// Secret is the server-side representation of an encrypted record.
// The server stores only ciphertext, nonce and synchronisation bookkeeping.
type Secret struct {
	ID              string
	Ciphertext      []byte
	Nonce           []byte
	ClientUpdatedAt time.Time
	ClientID        string
	Deleted         bool
	Revision        int64
	UpdatedAt       time.Time
}

// Entry is a decrypted secret exposed to the client user.
type Entry struct {
	ID        string
	Payload   Payload
	UpdatedAt time.Time
	Deleted   bool
}

// PushResult reports which local changes lost a conflict and the current cursor.
type PushResult struct {
	Conflicts []Secret
	Cursor    int64
}

// PullResult is a batch of changes in revision order with the cursor to store next.
type PullResult struct {
	Items  []Secret
	Cursor int64
}
