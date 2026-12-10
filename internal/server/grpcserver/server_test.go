package grpcserver_test

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	pb "github.com/voidrunr/gophkeeper/api/gophkeeper/v1"
	"github.com/voidrunr/gophkeeper/internal/auth"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/repository/memory"
	"github.com/voidrunr/gophkeeper/internal/server/grpcserver"
	"github.com/voidrunr/gophkeeper/internal/service"
)

func testClient(t *testing.T) (pb.AuthServiceClient, pb.SecretsServiceClient, func()) {
	t.Helper()
	store := memory.New()
	authSvc := auth.New(store.Users(), store.Tokens(), auth.NewJWTManager("0123456789abcdef0123456789abcdef", time.Hour))
	grpcServer := grpc.NewServer(grpc.UnaryInterceptor(grpcserver.AuthInterceptor(authSvc)))
	grpcserver.New(authSvc, service.NewSecrets(store.Secrets())).RegisterServices(grpcServer)
	listener := bufconn.Listen(1024 * 1024)
	go func() { _ = grpcServer.Serve(listener) }()
	conn, err := grpc.NewClient("passthrough://bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	return pb.NewAuthServiceClient(conn), pb.NewSecretsServiceClient(conn), func() {
		_ = conn.Close()
		grpcServer.Stop()
	}
}

func TestGRPCAuthAndSync(t *testing.T) {
	authClient, secretsClient, cleanup := testClient(t)
	defer cleanup()
	ctx := context.Background()
	hash, err := crypto.HashPassword("password")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := authClient.Register(ctx, &pb.RegisterRequest{
		Login: "alice", PasswordHash: hash, KdfSalt: []byte("salt"),
		WrappedKey: []byte("key"), WrapNonce: []byte("nonce"),
	})
	if err != nil {
		t.Fatal(err)
	}
	login, err := authClient.Login(ctx, &pb.LoginRequest{Login: "alice", PasswordHash: hash})
	if err != nil || string(login.GetWrappedKey()) != "key" || login.GetPasswordHash() == "" {
		t.Fatalf("login: %v %#v", err, login)
	}
	recomputed, err := crypto.RecomputePasswordHash(login.GetPasswordHash(), "password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authClient.Login(ctx, &pb.LoginRequest{Login: "alice", PasswordHash: recomputed}); err != nil {
		t.Fatalf("login with recomputed verifier: %v", err)
	}
	refreshed, err := authClient.Refresh(ctx, &pb.RefreshRequest{RefreshToken: pair.GetRefreshToken()})
	if err != nil || refreshed.GetAccessToken() == "" {
		t.Fatalf("refresh: %v %#v", err, refreshed)
	}
	if _, err = authClient.Logout(ctx, &pb.LogoutRequest{RefreshToken: refreshed.GetRefreshToken()}); err != nil {
		t.Fatal(err)
	}

	_, err = secretsClient.Push(ctx, &pb.PushRequest{Items: []*pb.SecretItem{{Id: "s1", Ciphertext: []byte("ct"), Nonce: []byte("n")}}})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated push: %v", err)
	}
	authed := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+pair.GetAccessToken())
	item := &pb.SecretItem{
		Id: "s1", Ciphertext: []byte("ct"), Nonce: []byte("n"),
		ClientUpdatedUnixMs: time.Now().UnixMilli(), ClientId: "client-1",
	}
	push, err := secretsClient.Push(authed, &pb.PushRequest{Items: []*pb.SecretItem{item}})
	if err != nil || push.GetCursor() != 1 {
		t.Fatalf("push: %v %#v", err, push)
	}
	pull, err := secretsClient.Pull(authed, &pb.PullRequest{Since: 0, Limit: 10})
	if err != nil || len(pull.GetItems()) != 1 || pull.GetCursor() != 1 {
		t.Fatalf("pull: %v %#v", err, pull)
	}
	if string(pull.GetItems()[0].GetCiphertext()) != "ct" {
		t.Fatal("ciphertext mismatch")
	}
}
