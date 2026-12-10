// Package server holds helpers shared by the gRPC and HTTP transports.
package server

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"

	"github.com/voidrunr/gophkeeper/internal/domain"
)

type userIDKey struct{}

// WithUserID returns a context carrying an authenticated user ID.
func WithUserID(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, userIDKey{}, userID)
}

// UserIDFromContext extracts the authenticated user ID.
func UserIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(userIDKey{}).(string)
	return id, ok && id != ""
}

// HTTPStatus maps a domain error to an HTTP status code.
func HTTPStatus(err error) int {
	switch {
	case err == nil:
		return 200
	case errors.Is(err, domain.ErrUnauthorized), errors.Is(err, domain.ErrInvalidToken),
		errors.Is(err, domain.ErrInvalidCredentials):
		return 401
	case errors.Is(err, domain.ErrUserExists):
		return 409
	case errors.Is(err, domain.ErrNotFound), errors.Is(err, domain.ErrUserNotFound):
		return 404
	case errors.Is(err, domain.ErrInvalidInput):
		return 400
	default:
		return 500
	}
}

// GRPCCode maps a domain error to a gRPC status code.
func GRPCCode(err error) codes.Code {
	switch {
	case err == nil:
		return codes.OK
	case errors.Is(err, domain.ErrUnauthorized), errors.Is(err, domain.ErrInvalidToken),
		errors.Is(err, domain.ErrInvalidCredentials):
		return codes.Unauthenticated
	case errors.Is(err, domain.ErrUserExists):
		return codes.AlreadyExists
	case errors.Is(err, domain.ErrNotFound), errors.Is(err, domain.ErrUserNotFound):
		return codes.NotFound
	case errors.Is(err, domain.ErrInvalidInput):
		return codes.InvalidArgument
	default:
		return codes.Internal
	}
}
