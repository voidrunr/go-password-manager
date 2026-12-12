package runner

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/auth"
	"github.com/voidrunr/gophkeeper/internal/repository/memory"
	"github.com/voidrunr/gophkeeper/internal/service"
)

func testConfig(t *testing.T, listener net.Listener) Config {
	t.Helper()
	store := memory.New()
	authSvc := auth.New(store.Users(), store.Tokens(),
		auth.NewJWTManager("0123456789abcdef0123456789abcdef", time.Hour))
	return Config{Listener: listener, Auth: authSvc, Secrets: service.NewSecrets(store.Secrets())}
}

func startServer(t *testing.T) (string, net.Listener, <-chan error, context.CancelFunc) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, testConfig(t, listener)) }()
	baseURL := "http://" + listener.Addr().String()
	waitForHealth(t, baseURL+"/healthz")
	return baseURL, listener, done, cancel
}

func TestServeShutsDownOnContextCancel(t *testing.T) {
	_, listener, done, cancel := startServer(t)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 100*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("listener still accepts connections after shutdown")
	}
}

func TestServeStopsWhenListenerCloses(t *testing.T) {
	_, listener, done, cancel := startServer(t)
	defer cancel()

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the listener was closed")
	}
}

func waitForHealth(t *testing.T, url string) {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("health endpoint %s did not become ready", url)
}
