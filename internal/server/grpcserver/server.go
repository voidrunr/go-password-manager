// Package grpcserver exposes the auth and secrets services over gRPC.
package grpcserver

import (
	"context"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/voidrunr/gophkeeper/api/gophkeeper/v1"
	"github.com/voidrunr/gophkeeper/internal/auth"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/server"
	"github.com/voidrunr/gophkeeper/internal/service"
)

// Server implements both generated gRPC service interfaces.
type Server struct {
	pb.UnimplementedAuthServiceServer
	pb.UnimplementedSecretsServiceServer

	auth    *auth.Service
	secrets *service.Secrets
}

// New returns a gRPC server backed by the given services.
func New(authService *auth.Service, secretsService *service.Secrets) *Server {
	return &Server{auth: authService, secrets: secretsService}
}

// RegisterServices adds both services to a gRPC server.
func (s *Server) RegisterServices(grpcServer *grpc.Server) {
	pb.RegisterAuthServiceServer(grpcServer, s)
	pb.RegisterSecretsServiceServer(grpcServer, s)
}

// Register creates a user account.
func (s *Server) Register(ctx context.Context, req *pb.RegisterRequest) (*pb.TokenPair, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	pair, err := s.auth.Register(ctx, domain.RegisterRequest{
		Login:        req.GetLogin(),
		PasswordHash: req.GetPasswordHash(),
		KDFSalt:      req.GetKdfSalt(),
		WrappedKey:   req.GetWrappedKey(),
		WrapNonce:    req.GetWrapNonce(),
	})
	if err != nil {
		return nil, status.Error(server.GRPCCode(err), err.Error())
	}
	return &pb.TokenPair{AccessToken: pair.AccessToken, RefreshToken: pair.RefreshToken}, nil
}

// Login authenticates a user and returns the wrapped data key.
func (s *Server) Login(ctx context.Context, req *pb.LoginRequest) (*pb.LoginResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	result, err := s.auth.Login(ctx, domain.Credentials{Login: req.GetLogin(), PasswordHash: req.GetPasswordHash()})
	if err != nil {
		return nil, status.Error(server.GRPCCode(err), err.Error())
	}
	return &pb.LoginResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		PasswordHash: result.PasswordHash,
		KdfSalt:      result.KDFSalt,
		WrappedKey:   result.WrappedKey,
		WrapNonce:    result.WrapNonce,
	}, nil
}

// LoginHint returns verifier parameters for a client without a local vault.
func (s *Server) LoginHint(ctx context.Context, req *pb.LoginHintRequest) (*pb.LoginHintResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	hint, err := s.auth.PasswordHint(ctx, req.GetLogin())
	if err != nil {
		return nil, status.Error(server.GRPCCode(err), err.Error())
	}
	return &pb.LoginHintResponse{
		Salt: hint.Salt, Memory: int32(hint.Memory), Time: int32(hint.Time), Threads: int32(hint.Threads),
	}, nil
}

// Refresh rotates a refresh token.
func (s *Server) Refresh(ctx context.Context, req *pb.RefreshRequest) (*pb.TokenPair, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	pair, err := s.auth.Refresh(ctx, req.GetRefreshToken())
	if err != nil {
		return nil, status.Error(server.GRPCCode(err), err.Error())
	}
	return &pb.TokenPair{AccessToken: pair.AccessToken, RefreshToken: pair.RefreshToken}, nil
}

// Logout revokes a refresh token family.
func (s *Server) Logout(ctx context.Context, req *pb.LogoutRequest) (*pb.LogoutResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	if err := s.auth.Logout(ctx, req.GetRefreshToken()); err != nil {
		return nil, status.Error(server.GRPCCode(err), err.Error())
	}
	return &pb.LogoutResponse{}, nil
}

// Push applies encrypted local changes.
func (s *Server) Push(ctx context.Context, req *pb.PushRequest) (*pb.PushResponse, error) {
	userID, ok := server.UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user identity")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	items := make([]domain.Secret, 0, len(req.GetItems()))
	for _, item := range req.GetItems() {
		items = append(items, fromProto(item))
	}
	result, err := s.secrets.Push(ctx, userID, items)
	if err != nil {
		return nil, status.Error(server.GRPCCode(err), err.Error())
	}
	conflicts := make([]*pb.SecretItem, 0, len(result.Conflicts))
	for _, item := range result.Conflicts {
		conflicts = append(conflicts, toProto(item))
	}
	return &pb.PushResponse{Conflicts: conflicts, Cursor: result.Cursor}, nil
}

// Pull returns changes after the supplied cursor.
func (s *Server) Pull(ctx context.Context, req *pb.PullRequest) (*pb.PullResponse, error) {
	userID, ok := server.UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user identity")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}
	result, err := s.secrets.Pull(ctx, userID, req.GetSince(), int(req.GetLimit()))
	if err != nil {
		return nil, status.Error(server.GRPCCode(err), err.Error())
	}
	items := make([]*pb.SecretItem, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, toProto(item))
	}
	return &pb.PullResponse{Items: items, Cursor: result.Cursor}, nil
}

// AuthInterceptor validates the bearer access token for non-public methods.
func AuthInterceptor(authService *auth.Service) grpc.UnaryServerInterceptor {
	public := map[string]bool{
		"/gophkeeper.v1.AuthService/Register":  true,
		"/gophkeeper.v1.AuthService/Login":     true,
		"/gophkeeper.v1.AuthService/Refresh":   true,
		"/gophkeeper.v1.AuthService/Logout":    true,
		"/gophkeeper.v1.AuthService/LoginHint": true,
	}
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if public[info.FullMethod] {
			return handler(ctx, req)
		}
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing metadata")
		}
		values := md.Get("authorization")
		if len(values) == 0 || !strings.HasPrefix(values[0], "Bearer ") {
			return nil, status.Error(codes.Unauthenticated, "missing bearer token")
		}
		userID, err := authService.UserIDFromAccessToken(strings.TrimPrefix(values[0], "Bearer "))
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, "invalid access token")
		}
		return handler(server.WithUserID(ctx, userID), req)
	}
}

func fromProto(item *pb.SecretItem) domain.Secret {
	return domain.Secret{
		ID:              item.GetId(),
		Ciphertext:      item.GetCiphertext(),
		Nonce:           item.GetNonce(),
		ClientUpdatedAt: time.UnixMilli(item.GetClientUpdatedUnixMs()).UTC(),
		ClientID:        item.GetClientId(),
		Deleted:         item.GetDeleted(),
	}
}

func toProto(item domain.Secret) *pb.SecretItem {
	return &pb.SecretItem{
		Id:                  item.ID,
		Ciphertext:          item.Ciphertext,
		Nonce:               item.Nonce,
		ClientUpdatedUnixMs: item.ClientUpdatedAt.UnixMilli(),
		ClientId:            item.ClientID,
		Deleted:             item.Deleted,
	}
}
