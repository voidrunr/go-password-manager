package transport

import (
	"context"
	"errors"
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
	"github.com/voidrunr/gophkeeper/internal/domain"
)

type fakeAuthService struct {
	pb.UnimplementedAuthServiceServer
	err         error
	registerReq *pb.RegisterRequest
	hintReq     *pb.LoginHintRequest
	loginReq    *pb.LoginRequest
	refreshReq  *pb.RefreshRequest
	logoutReq   *pb.LogoutRequest
}

func (f *fakeAuthService) Register(_ context.Context, req *pb.RegisterRequest) (*pb.TokenPair, error) {
	f.registerReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &pb.TokenPair{AccessToken: "reg-access", RefreshToken: "reg-refresh"}, nil
}

func (f *fakeAuthService) LoginHint(_ context.Context, req *pb.LoginHintRequest) (*pb.LoginHintResponse, error) {
	f.hintReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &pb.LoginHintResponse{Salt: []byte{7, 8}, Memory: 64, Time: 3, Threads: 2}, nil
}

func (f *fakeAuthService) Login(_ context.Context, req *pb.LoginRequest) (*pb.LoginResponse, error) {
	f.loginReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &pb.LoginResponse{
		AccessToken: "login-access", RefreshToken: "login-refresh", PasswordHash: "phc2",
		KdfSalt: []byte{1}, WrappedKey: []byte{2}, WrapNonce: []byte{3},
	}, nil
}

func (f *fakeAuthService) Refresh(_ context.Context, req *pb.RefreshRequest) (*pb.TokenPair, error) {
	f.refreshReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &pb.TokenPair{AccessToken: "new-access", RefreshToken: "new-refresh"}, nil
}

func (f *fakeAuthService) Logout(_ context.Context, req *pb.LogoutRequest) (*pb.LogoutResponse, error) {
	f.logoutReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &pb.LogoutResponse{}, nil
}

type fakeSecretsService struct {
	pb.UnimplementedSecretsServiceServer
	err       error
	pushReq   *pb.PushRequest
	pullReq   *pb.PullRequest
	pushToken string
	pullToken string
}

func (f *fakeSecretsService) Push(ctx context.Context, req *pb.PushRequest) (*pb.PushResponse, error) {
	f.pushReq = req
	f.pushToken = incomingToken(ctx)
	if f.err != nil {
		return nil, f.err
	}
	return &pb.PushResponse{Conflicts: []*pb.SecretItem{protoSecret("conflict", true)}, Cursor: 42}, nil
}

func (f *fakeSecretsService) Pull(ctx context.Context, req *pb.PullRequest) (*pb.PullResponse, error) {
	f.pullReq = req
	f.pullToken = incomingToken(ctx)
	if f.err != nil {
		return nil, f.err
	}
	return &pb.PullResponse{Items: []*pb.SecretItem{protoSecret("item", false)}, Cursor: 43}, nil
}

func incomingToken(ctx context.Context) string {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("authorization")
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func protoSecret(id string, deleted bool) *pb.SecretItem {
	return &pb.SecretItem{
		Id: id, Ciphertext: []byte("cipher-" + id), Nonce: []byte("nonce-" + id),
		ClientUpdatedUnixMs: 1700000000123, ClientId: "client-" + id, Deleted: deleted,
	}
}

func newGRPCTestClient(t *testing.T, auth pb.AuthServiceServer, secrets pb.SecretsServiceServer) *grpcClient {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	pb.RegisterAuthServiceServer(server, auth)
	pb.RegisterSecretsServiceServer(server, secrets)
	go func() {
		_ = server.Serve(listener)
	}()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		server.Stop()
		_ = listener.Close()
	})
	return &grpcClient{conn: conn, auth: pb.NewAuthServiceClient(conn), secrets: pb.NewSecretsServiceClient(conn)}
}

func TestGRPCClientSuccessPaths(t *testing.T) {
	auth := &fakeAuthService{}
	secrets := &fakeSecretsService{}
	client := newGRPCTestClient(t, auth, secrets)

	pair, err := client.Register(t.Context(), domain.RegisterRequest{
		Login: "alice", PasswordHash: "phc",
		KDFSalt: []byte{1}, WrappedKey: []byte{2}, WrapNonce: []byte{3},
	})
	if err != nil {
		t.Fatal(err)
	}
	if pair.AccessToken != "reg-access" || pair.RefreshToken != "reg-refresh" {
		t.Fatalf("unexpected pair: %+v", pair)
	}
	if auth.registerReq.GetLogin() != "alice" || auth.registerReq.GetPasswordHash() != "phc" {
		t.Fatalf("unexpected register request: %+v", auth.registerReq)
	}
	if string(auth.registerReq.GetKdfSalt()) != string([]byte{1}) || string(auth.registerReq.GetWrappedKey()) != string([]byte{2}) || string(auth.registerReq.GetWrapNonce()) != string([]byte{3}) {
		t.Fatalf("unexpected key material: %+v", auth.registerReq)
	}

	hint, err := client.LoginHint(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if auth.hintReq.GetLogin() != "alice" {
		t.Fatalf("hint login = %q", auth.hintReq.GetLogin())
	}
	if string(hint.Salt) != string([]byte{7, 8}) || hint.Memory != 64 || hint.Time != 3 || hint.Threads != 2 {
		t.Fatalf("unexpected hint: %+v", hint)
	}

	result, err := client.Login(t.Context(), domain.Credentials{Login: "alice", PasswordHash: "phc"})
	if err != nil {
		t.Fatal(err)
	}
	if auth.loginReq.GetLogin() != "alice" || auth.loginReq.GetPasswordHash() != "phc" {
		t.Fatalf("unexpected login request: %+v", auth.loginReq)
	}
	if result.AccessToken != "login-access" || result.RefreshToken != "login-refresh" || result.PasswordHash != "phc2" {
		t.Fatalf("unexpected login result: %+v", result)
	}
	if string(result.KDFSalt) != string([]byte{1}) || string(result.WrappedKey) != string([]byte{2}) || string(result.WrapNonce) != string([]byte{3}) {
		t.Fatalf("unexpected login key material: %+v", result)
	}

	pair, err = client.Refresh(t.Context(), "old-refresh")
	if err != nil {
		t.Fatal(err)
	}
	if auth.refreshReq.GetRefreshToken() != "old-refresh" {
		t.Fatalf("refresh token = %q", auth.refreshReq.GetRefreshToken())
	}
	if pair.AccessToken != "new-access" || pair.RefreshToken != "new-refresh" {
		t.Fatalf("unexpected refreshed pair: %+v", pair)
	}

	if err = client.Logout(t.Context(), "old-refresh"); err != nil {
		t.Fatal(err)
	}
	if auth.logoutReq.GetRefreshToken() != "old-refresh" {
		t.Fatalf("logout token = %q", auth.logoutReq.GetRefreshToken())
	}

	item := domain.Secret{
		ID: "s1", Ciphertext: []byte("secret"), Nonce: []byte("nonce"),
		ClientUpdatedAt: time.UnixMilli(1700000000456).UTC(), ClientID: "cid", Deleted: true,
	}
	pushResult, err := client.Push(t.Context(), "access", []domain.Secret{item})
	if err != nil {
		t.Fatal(err)
	}
	if secrets.pushToken != "Bearer access" || len(secrets.pushReq.GetItems()) != 1 {
		t.Fatalf("unexpected push call: token %q, items %d", secrets.pushToken, len(secrets.pushReq.GetItems()))
	}
	sent := secrets.pushReq.GetItems()[0]
	if sent.GetId() != item.ID || string(sent.GetCiphertext()) != "secret" || string(sent.GetNonce()) != "nonce" {
		t.Fatalf("unexpected pushed item: %+v", sent)
	}
	if sent.GetClientUpdatedUnixMs() != item.ClientUpdatedAt.UnixMilli() || sent.GetClientId() != "cid" || !sent.GetDeleted() {
		t.Fatalf("unexpected pushed metadata: %+v", sent)
	}
	if pushResult.Cursor != 42 || len(pushResult.Conflicts) != 1 {
		t.Fatalf("unexpected push result: %+v", pushResult)
	}
	conflict := pushResult.Conflicts[0]
	if conflict.ID != "conflict" || string(conflict.Ciphertext) != "cipher-conflict" || string(conflict.Nonce) != "nonce-conflict" {
		t.Fatalf("unexpected conflict: %+v", conflict)
	}
	if conflict.ClientID != "client-conflict" || !conflict.Deleted || conflict.ClientUpdatedAt.UnixMilli() != 1700000000123 {
		t.Fatalf("unexpected conflict metadata: %+v", conflict)
	}

	pullResult, err := client.Pull(t.Context(), "access2", 12, 25)
	if err != nil {
		t.Fatal(err)
	}
	if secrets.pullToken != "Bearer access2" {
		t.Fatalf("pull token = %q", secrets.pullToken)
	}
	if secrets.pullReq.GetSince() != 12 || secrets.pullReq.GetLimit() != 25 {
		t.Fatalf("unexpected pull request: %+v", secrets.pullReq)
	}
	if pullResult.Cursor != 43 || len(pullResult.Items) != 1 || pullResult.Items[0].ID != "item" {
		t.Fatalf("unexpected pull result: %+v", pullResult)
	}

	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGRPCClientErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		code codes.Code
		want error
	}{
		{"unauthenticated", codes.Unauthenticated, domain.ErrUnauthorized},
		{"already exists", codes.AlreadyExists, domain.ErrUserExists},
		{"invalid argument", codes.InvalidArgument, domain.ErrInvalidInput},
		{"not found", codes.NotFound, domain.ErrNotFound},
		{"internal", codes.Internal, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			failure := status.Error(tc.code, "boom")
			auth := &fakeAuthService{err: failure}
			secrets := &fakeSecretsService{err: failure}
			client := newGRPCTestClient(t, auth, secrets)
			calls := []func() error{
				func() error { _, err := client.Register(t.Context(), domain.RegisterRequest{}); return err },
				func() error { _, err := client.LoginHint(t.Context(), "alice"); return err },
				func() error { _, err := client.Login(t.Context(), domain.Credentials{}); return err },
				func() error { _, err := client.Refresh(t.Context(), "token"); return err },
				func() error { return client.Logout(t.Context(), "token") },
				func() error { _, err := client.Push(t.Context(), "token", nil); return err },
				func() error { _, err := client.Pull(t.Context(), "token", 0, 1); return err },
			}
			for _, call := range calls {
				err := call()
				if err == nil {
					t.Fatal("expected an error")
				}
				if tc.want != nil {
					if !errors.Is(err, tc.want) {
						t.Fatalf("got %v, want %v", err, tc.want)
					}
					continue
				}
				if status.Code(err) != tc.code {
					t.Fatalf("got %v, want code %v", err, tc.code)
				}
			}
		})
	}
}

func TestGRPCHelpers(t *testing.T) {
	if err := mapGRPCError(nil); err != nil {
		t.Fatalf("nil error mapped to %v", err)
	}
	ctx := withToken(context.Background(), "abc")
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		t.Fatal("missing outgoing metadata")
	}
	values := md.Get("authorization")
	if len(values) != 1 || values[0] != "Bearer abc" {
		t.Fatalf("unexpected authorization metadata: %v", values)
	}

	want := domain.Secret{
		ID: "s1", Ciphertext: []byte("c"), Nonce: []byte("n"),
		ClientUpdatedAt: time.UnixMilli(1700000000123).UTC(), ClientID: "cid", Deleted: true,
	}
	got := fromProto(toProto(want))
	if got.ID != want.ID || string(got.Ciphertext) != "c" || string(got.Nonce) != "n" {
		t.Fatalf("unexpected round trip: %+v", got)
	}
	if !got.ClientUpdatedAt.Equal(want.ClientUpdatedAt) || got.ClientID != "cid" || !got.Deleted {
		t.Fatalf("unexpected round trip metadata: %+v", got)
	}
	empty := fromProto(nil)
	if empty.ID != "" || !empty.ClientUpdatedAt.Equal(time.UnixMilli(0).UTC()) {
		t.Fatalf("unexpected zero value conversion: %+v", empty)
	}
}
