package transport

import (
	"context"
	"crypto/tls"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/voidrunr/gophkeeper/api/gophkeeper/v1"
	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

type grpcClient struct {
	conn    *grpc.ClientConn
	auth    pb.AuthServiceClient
	secrets pb.SecretsServiceClient
}

// NewGRPC connects to a gRPC server. TLS is enabled with cfg.TLS and uses the
// system certificate pool and the host from cfg.Server for verification.
func NewGRPC(cfg config.ClientConfig) (Client, error) {
	target := cfg.Server
	if !strings.Contains(target, "://") {
		target = "passthrough:///" + target
	}
	transportCredentials := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverHost(cfg.Server)})
	if !cfg.TLS {
		transportCredentials = insecure.NewCredentials()
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(transportCredentials))
	if err != nil {
		return nil, err
	}
	return &grpcClient{
		conn:    conn,
		auth:    pb.NewAuthServiceClient(conn),
		secrets: pb.NewSecretsServiceClient(conn),
	}, nil
}

// Register implements transport.Client.
func (c *grpcClient) Register(ctx context.Context, req domain.RegisterRequest) (domain.TokenPair, error) {
	pair, err := c.auth.Register(ctx, &pb.RegisterRequest{
		Login: req.Login, PasswordHash: req.PasswordHash,
		KdfSalt: req.KDFSalt, WrappedKey: req.WrappedKey, WrapNonce: req.WrapNonce,
	})
	if err != nil {
		return domain.TokenPair{}, mapGRPCError(err)
	}
	return domain.TokenPair{AccessToken: pair.GetAccessToken(), RefreshToken: pair.GetRefreshToken()}, nil
}

// LoginHint implements transport.Client.
func (c *grpcClient) LoginHint(ctx context.Context, login string) (domain.PasswordHint, error) {
	hint, err := c.auth.LoginHint(ctx, &pb.LoginHintRequest{Login: login})
	if err != nil {
		return domain.PasswordHint{}, mapGRPCError(err)
	}
	return domain.PasswordHint{
		Salt: hint.GetSalt(), Memory: int(hint.GetMemory()),
		Time: int(hint.GetTime()), Threads: int(hint.GetThreads()),
	}, nil
}

// Login implements transport.Client.
func (c *grpcClient) Login(ctx context.Context, creds domain.Credentials) (domain.LoginResult, error) {
	result, err := c.auth.Login(ctx, &pb.LoginRequest{Login: creds.Login, PasswordHash: creds.PasswordHash})
	if err != nil {
		return domain.LoginResult{}, mapGRPCError(err)
	}
	return domain.LoginResult{
		AccessToken: result.GetAccessToken(), RefreshToken: result.GetRefreshToken(),
		PasswordHash: result.GetPasswordHash(), KDFSalt: result.GetKdfSalt(),
		WrappedKey: result.GetWrappedKey(), WrapNonce: result.GetWrapNonce(),
	}, nil
}

// Refresh implements transport.Client.
func (c *grpcClient) Refresh(ctx context.Context, refreshToken string) (domain.TokenPair, error) {
	pair, err := c.auth.Refresh(ctx, &pb.RefreshRequest{RefreshToken: refreshToken})
	if err != nil {
		return domain.TokenPair{}, mapGRPCError(err)
	}
	return domain.TokenPair{AccessToken: pair.GetAccessToken(), RefreshToken: pair.GetRefreshToken()}, nil
}

// Logout implements transport.Client.
func (c *grpcClient) Logout(ctx context.Context, refreshToken string) error {
	_, err := c.auth.Logout(ctx, &pb.LogoutRequest{RefreshToken: refreshToken})
	return mapGRPCError(err)
}

// Push implements transport.Client.
func (c *grpcClient) Push(ctx context.Context, accessToken string, items []domain.Secret) (domain.PushResult, error) {
	request := &pb.PushRequest{Items: make([]*pb.SecretItem, 0, len(items))}
	for _, item := range items {
		request.Items = append(request.Items, toProto(item))
	}
	result, err := c.secrets.Push(withToken(ctx, accessToken), request)
	if err != nil {
		return domain.PushResult{}, mapGRPCError(err)
	}
	conflicts := make([]domain.Secret, 0, len(result.GetConflicts()))
	for _, item := range result.GetConflicts() {
		conflicts = append(conflicts, fromProto(item))
	}
	return domain.PushResult{Conflicts: conflicts, Cursor: result.GetCursor()}, nil
}

// Pull implements transport.Client.
func (c *grpcClient) Pull(ctx context.Context, accessToken string, since int64, limit int) (domain.PullResult, error) {
	result, err := c.secrets.Pull(withToken(ctx, accessToken), &pb.PullRequest{
		Since: since, Limit: int32(limit),
	})
	if err != nil {
		return domain.PullResult{}, mapGRPCError(err)
	}
	items := make([]domain.Secret, 0, len(result.GetItems()))
	for _, item := range result.GetItems() {
		items = append(items, fromProto(item))
	}
	return domain.PullResult{Items: items, Cursor: result.GetCursor()}, nil
}

// Close implements transport.Client.
func (c *grpcClient) Close() error { return c.conn.Close() }

func withToken(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

func toProto(item domain.Secret) *pb.SecretItem {
	return &pb.SecretItem{
		Id: item.ID, Ciphertext: item.Ciphertext, Nonce: item.Nonce,
		ClientUpdatedUnixMs: item.ClientUpdatedAt.UnixMilli(),
		ClientId:            item.ClientID, Deleted: item.Deleted,
	}
}

func fromProto(item *pb.SecretItem) domain.Secret {
	return domain.Secret{
		ID: item.GetId(), Ciphertext: item.GetCiphertext(), Nonce: item.GetNonce(),
		ClientUpdatedAt: time.UnixMilli(item.GetClientUpdatedUnixMs()).UTC(),
		ClientID:        item.GetClientId(), Deleted: item.GetDeleted(),
	}
}

func mapGRPCError(err error) error {
	if err == nil {
		return nil
	}
	switch status.Code(err) {
	case codes.Unauthenticated:
		return domain.ErrUnauthorized
	case codes.AlreadyExists:
		return domain.ErrUserExists
	case codes.InvalidArgument:
		return domain.ErrInvalidInput
	case codes.NotFound:
		return domain.ErrNotFound
	default:
		return err
	}
}
