package domain

import "errors"

var (
	// ErrInvalidCredentials is returned when a login or verifier does not match.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrUserExists is returned when a login is already registered.
	ErrUserExists = errors.New("user already exists")
	// ErrUserNotFound is returned when no account matches the login.
	ErrUserNotFound = errors.New("user not found")
	// ErrUnauthorized is returned for a missing, expired or revoked access token.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrInvalidToken is returned for an expired or revoked refresh token.
	ErrInvalidToken = errors.New("invalid refresh token")
	// ErrInvalidInput is returned for malformed client input.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNotFound is returned when a secret does not exist locally.
	ErrNotFound = errors.New("secret not found")
)
