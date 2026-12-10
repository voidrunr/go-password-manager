// Package transport provides the client-side view of the GophKeeper API over
// either gRPC or REST. The chosen transport is transparent to the core.
package transport

import (
	"context"
	"fmt"
	"net"
	"net/url"

	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

// Client is the transport surface used by the client core.
type Client interface {
	// Register creates an account from client-derived key material.
	Register(ctx context.Context, req domain.RegisterRequest) (domain.TokenPair, error)
	// LoginHint returns the salt and cost parameters of the password verifier.
	LoginHint(ctx context.Context, login string) (domain.PasswordHint, error)
	// Login authenticates and returns tokens plus wrapped key material.
	Login(ctx context.Context, creds domain.Credentials) (domain.LoginResult, error)
	// Refresh rotates the refresh token.
	Refresh(ctx context.Context, refreshToken string) (domain.TokenPair, error)
	// Logout revokes the refresh token family.
	Logout(ctx context.Context, refreshToken string) error
	// Push uploads encrypted local changes.
	Push(ctx context.Context, accessToken string, items []domain.Secret) (domain.PushResult, error)
	// Pull downloads changes after a cursor.
	Pull(ctx context.Context, accessToken string, since int64, limit int) (domain.PullResult, error)
	// Close releases the underlying connection.
	Close() error
}

// New builds the client selected by cfg.Transport.
func New(cfg config.ClientConfig) (Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	switch cfg.Transport {
	case "grpc":
		return NewGRPC(cfg)
	case "http":
		return NewHTTP(cfg), nil
	default:
		return nil, fmt.Errorf("unsupported transport %q", cfg.Transport)
	}
}

func serverHost(address string) string {
	if parsed, err := url.Parse(address); err == nil && parsed.Host != "" {
		address = parsed.Host
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}
