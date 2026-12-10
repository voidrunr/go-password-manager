package transport

import (
	"testing"

	"github.com/voidrunr/gophkeeper/internal/config"
)

func TestServerHost(t *testing.T) {
	cases := []struct {
		address string
		want    string
	}{
		{"localhost:8080", "localhost"},
		{"http://localhost:8080", "localhost"},
		{"https://example.com", "example.com"},
		{"http://127.0.0.1:1234/path", "127.0.0.1"},
		{"example.com", "example.com"},
		{"[::1]:9090", "::1"},
	}
	for _, tc := range cases {
		if got := serverHost(tc.address); got != tc.want {
			t.Errorf("serverHost(%q) = %q, want %q", tc.address, got, tc.want)
		}
	}
}

func TestNewSelectsTransport(t *testing.T) {
	cfg := config.ClientConfig{Server: "127.0.0.1:8080", Transport: "http"}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.(*httpClient); !ok {
		t.Fatalf("http transport produced %T", client)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}

	cfg.Transport = "grpc"
	client, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.(*grpcClient); !ok {
		t.Fatalf("grpc transport produced %T", client)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}

	cfg.Transport = "soap"
	if _, err = New(cfg); err == nil {
		t.Fatal("unsupported transport must be rejected")
	}
}
