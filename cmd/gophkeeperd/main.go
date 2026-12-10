// Command gophkeeperd runs the GophKeeper server with gRPC and REST on one port.
package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/voidrunr/gophkeeper/internal/auth"
	"github.com/voidrunr/gophkeeper/internal/buildinfo"
	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/migrate"
	"github.com/voidrunr/gophkeeper/internal/repository/postgres"
	"github.com/voidrunr/gophkeeper/internal/server/runner"
	"github.com/voidrunr/gophkeeper/internal/service"
)

func main() {
	cfg, err := config.LoadServer(os.Args[1:])
	if err != nil {
		_, _ = os.Stderr.WriteString("configuration error: " + err.Error() + "\n")
		os.Exit(2)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: parseLevel(cfg.LogLevel)}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := postgres.New(ctx, cfg.DSN)
	if err != nil {
		logger.Error("database unavailable", "error", err)
		os.Exit(1)
	}
	defer func() { _ = db.Close() }()
	if err = migrate.Up(ctx, db.DB()); err != nil {
		logger.Error("migrations failed", "error", err)
		os.Exit(1)
	}

	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		logger.Error("listen failed", "error", err)
		os.Exit(1)
	}
	if cfg.TLSCert != "" {
		certificate, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			logger.Error("TLS setup failed", "error", err)
			os.Exit(1)
		}
		listener = tls.NewListener(listener, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate},
		})
	}

	authService := auth.New(db.Users(), db.Tokens(), auth.NewJWTManager(cfg.JWTSecret, 15*time.Minute))
	secretsService := service.NewSecrets(db.Secrets())
	logger.Info("gophkeeperd started", "addr", cfg.Addr, "build", buildinfo.Get().String())
	if err = runner.Serve(ctx, runner.Config{Listener: listener, Auth: authService, Secrets: secretsService}); err != nil {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
	logger.Info("gophkeeperd stopped")
}

func parseLevel(name string) slog.Level {
	level, err := strconv.Atoi(name)
	if err == nil {
		return slog.Level(level)
	}
	switch name {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
