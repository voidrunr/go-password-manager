package domain

import "time"

// User is a stored account. PasswordHash is an Argon2id PHC string computed on
// the client, and WrappedKey is the data key encrypted with a key derived from
// the same password and KDFSalt.
type User struct {
	ID           string
	Login        string
	PasswordHash string
	KDFSalt      []byte
	WrappedKey   []byte
	WrapNonce    []byte
	CreatedAt    time.Time
}

// RegisterRequest is the server input for account creation.
type RegisterRequest struct {
	Login        string
	PasswordHash string
	KDFSalt      []byte
	WrappedKey   []byte
	WrapNonce    []byte
}

// Credentials is the server input for password authentication.
type Credentials struct {
	Login        string
	PasswordHash string
}

// PasswordHint carries the non-secret Argon2id parameters needed to rebuild a
// password verifier on a device that has no local vault yet.
type PasswordHint struct {
	Salt    []byte
	Memory  int
	Time    int
	Threads int
}

// LoginResult combines a token pair with the key material needed to unwrap the
// client's data key. PasswordHash lets the client rebuild the same verifier on
// subsequent logins without sending the password to the server.
type LoginResult struct {
	AccessToken  string
	RefreshToken string
	PasswordHash string
	KDFSalt      []byte
	WrappedKey   []byte
	WrapNonce    []byte
}

// TokenPair contains a short-lived access token and a rotating refresh token.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

// RefreshToken is the stored form of an opaque refresh token. Only its SHA-256
// hash is persisted; FamilyID links all tokens produced by one logout scope.
type RefreshToken struct {
	Hash      string
	UserID    string
	FamilyID  string
	ExpiresAt time.Time
	Revoked   bool
}
