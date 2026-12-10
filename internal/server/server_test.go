package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/voidrunr/gophkeeper/internal/domain"
)

type otherKey struct{}

func TestUserIDFromContext(t *testing.T) {
	tests := []struct {
		name   string
		ctx    context.Context
		want   string
		wantOK bool
	}{
		{name: "background", ctx: context.Background()},
		{name: "todo", ctx: context.TODO()},
		{name: "other key", ctx: context.WithValue(context.Background(), otherKey{}, "user-1")},
		{name: "wrong type", ctx: context.WithValue(context.Background(), userIDKey{}, 42)},
		{name: "empty", ctx: WithUserID(context.Background(), "")},
		{name: "present", ctx: WithUserID(context.Background(), "user-1"), want: "user-1", wantOK: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := UserIDFromContext(tc.ctx)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("UserIDFromContext() = %q, %v, want %q, %v", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestWithUserIDOverridesParent(t *testing.T) {
	parent := WithUserID(context.Background(), "user-1")
	child := WithUserID(parent, "user-2")
	if got, ok := UserIDFromContext(parent); !ok || got != "user-1" {
		t.Fatalf("parent changed to %q, %v", got, ok)
	}
	if got, ok := UserIDFromContext(child); !ok || got != "user-2" {
		t.Fatalf("child = %q, %v, want user-2", got, ok)
	}
}

type errorCase struct {
	name     string
	err      error
	wantHTTP int
	wantGRPC codes.Code
}

func errorCases() []errorCase {
	return []errorCase{
		{name: "nil", err: nil, wantHTTP: 200, wantGRPC: codes.OK},
		{name: "unauthorized", err: domain.ErrUnauthorized, wantHTTP: 401, wantGRPC: codes.Unauthenticated},
		{name: "wrapped unauthorized", err: fmt.Errorf("check token: %w", domain.ErrUnauthorized), wantHTTP: 401, wantGRPC: codes.Unauthenticated},
		{name: "invalid token", err: domain.ErrInvalidToken, wantHTTP: 401, wantGRPC: codes.Unauthenticated},
		{name: "invalid credentials", err: domain.ErrInvalidCredentials, wantHTTP: 401, wantGRPC: codes.Unauthenticated},
		{name: "user exists", err: domain.ErrUserExists, wantHTTP: 409, wantGRPC: codes.AlreadyExists},
		{name: "wrapped user exists", err: fmt.Errorf("register: %w", domain.ErrUserExists), wantHTTP: 409, wantGRPC: codes.AlreadyExists},
		{name: "not found", err: domain.ErrNotFound, wantHTTP: 404, wantGRPC: codes.NotFound},
		{name: "user not found", err: domain.ErrUserNotFound, wantHTTP: 404, wantGRPC: codes.NotFound},
		{name: "wrapped not found", err: fmt.Errorf("load: %w", domain.ErrNotFound), wantHTTP: 404, wantGRPC: codes.NotFound},
		{name: "invalid input", err: domain.ErrInvalidInput, wantHTTP: 400, wantGRPC: codes.InvalidArgument},
		{name: "wrapped invalid input", err: fmt.Errorf("validate: %w", domain.ErrInvalidInput), wantHTTP: 400, wantGRPC: codes.InvalidArgument},
		{name: "unknown", err: errors.New("boom"), wantHTTP: 500, wantGRPC: codes.Internal},
		{name: "wrapped unknown", err: fmt.Errorf("store: %w", errors.New("boom")), wantHTTP: 500, wantGRPC: codes.Internal},
	}
}

func TestHTTPStatus(t *testing.T) {
	for _, tc := range errorCases() {
		t.Run(tc.name, func(t *testing.T) {
			if got := HTTPStatus(tc.err); got != tc.wantHTTP {
				t.Fatalf("HTTPStatus(%v) = %d, want %d", tc.err, got, tc.wantHTTP)
			}
		})
	}
}

func TestGRPCCode(t *testing.T) {
	for _, tc := range errorCases() {
		t.Run(tc.name, func(t *testing.T) {
			if got := GRPCCode(tc.err); got != tc.wantGRPC {
				t.Fatalf("GRPCCode(%v) = %s, want %s", tc.err, got, tc.wantGRPC)
			}
		})
	}
}
