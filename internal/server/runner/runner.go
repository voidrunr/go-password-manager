// Package runner wires the gRPC and REST servers to a single cmux listener.
package runner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/soheilhy/cmux"
	"google.golang.org/grpc"

	"github.com/voidrunr/gophkeeper/internal/auth"
	"github.com/voidrunr/gophkeeper/internal/server/grpcserver"
	"github.com/voidrunr/gophkeeper/internal/server/httpapi"
	"github.com/voidrunr/gophkeeper/internal/service"
)

// Config holds the dependencies needed to start both transports.
type Config struct {
	Listener net.Listener
	Auth     *auth.Service
	Secrets  *service.Secrets
}

// Serve runs both transports until ctx is cancelled or a listener fails.
// gRPC is detected by its content-type header; all other traffic goes to REST.
func Serve(ctx context.Context, cfg Config) error {
	mux := cmux.New(cfg.Listener)
	grpcListener := mux.MatchWithWriters(cmux.HTTP2MatchHeaderFieldSendSettings("content-type", "application/grpc"))
	httpListener := mux.Match(cmux.HTTP1Fast(), cmux.HTTP2())

	grpcServer := grpc.NewServer(grpc.UnaryInterceptor(grpcserver.AuthInterceptor(cfg.Auth)))
	grpcserver.New(cfg.Auth, cfg.Secrets).RegisterServices(grpcServer)
	httpServer := &http.Server{
		Handler:           httpapi.New(cfg.Auth, cfg.Secrets).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 3)
	go func() { errCh <- grpcServer.Serve(grpcListener) }()
	go func() { errCh <- httpServer.Serve(httpListener) }()
	go func() { errCh <- mux.Serve() }()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if isExpectedShutdown(err) {
			return nil
		}
		stop(grpcServer, httpServer)
		return err
	}
	stop(grpcServer, httpServer)
	return nil
}

func stop(grpcServer *grpc.Server, httpServer *http.Server) {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	grpcServer.GracefulStop()
}

func isExpectedShutdown(err error) bool {
	return err == nil || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, http.ErrServerClosed) || errors.Is(err, grpc.ErrServerStopped)
}
