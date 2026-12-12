// Package runner wires the gRPC and REST servers to a single cmux listener.
package runner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/soheilhy/cmux"
	"golang.org/x/sync/errgroup"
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

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	g, gctx := errgroup.WithContext(ctx)
	serve := func(fn func() error) error {
		defer cancel()
		return fn()
	}
	g.Go(func() error { return serve(func() error { return grpcServer.Serve(grpcListener) }) })
	g.Go(func() error { return serve(func() error { return httpServer.Serve(httpListener) }) })
	g.Go(func() error { return serve(mux.Serve) })
	g.Go(func() error {
		<-gctx.Done()
		stop(grpcServer, httpServer, cfg.Listener)
		return nil
	})
	err := g.Wait()
	if isExpectedShutdown(err) {
		return nil
	}
	return err
}

func stop(grpcServer *grpc.Server, httpServer *http.Server, listener net.Listener) {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)

	graceCtx, graceCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer graceCancel()
	done := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-graceCtx.Done():
		grpcServer.Stop()
	}
	_ = listener.Close()
}

func isExpectedShutdown(err error) bool {
	return err == nil || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, cmux.ErrListenerClosed) ||
		errors.Is(err, http.ErrServerClosed) || errors.Is(err, grpc.ErrServerStopped)
}
