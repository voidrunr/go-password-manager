package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/voidrunr/gophkeeper/internal/config"
)

const daemonJWTSecret = "0123456789abcdef0123456789abcdef"

func clearDaemonEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"GOPHKEEPER_ADDR",
		"GOPHKEEPER_DSN",
		"GOPHKEEPER_JWT_SECRET",
		"GOPHKEEPER_TLS_CERT",
		"GOPHKEEPER_TLS_KEY",
		"GOPHKEEPER_LOG_LEVEL",
	} {
		t.Setenv(key, "")
	}
}

func validDaemonArgs() []string {
	return []string{"-dsn", "dsn-value", "-jwt-secret", daemonJWTSecret}
}

func discardFlagOutput(t *testing.T) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = old
		_ = w.Close()
		_, _ = io.Copy(io.Discard, r)
		_ = r.Close()
	})
}

func TestParseLevel(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  slog.Level
	}{
		{name: "debug", input: "debug", want: slog.LevelDebug},
		{name: "info", input: "info", want: slog.LevelInfo},
		{name: "warn", input: "warn", want: slog.LevelWarn},
		{name: "error", input: "error", want: slog.LevelError},
		{name: "numeric debug", input: "-4", want: slog.LevelDebug},
		{name: "numeric info", input: "0", want: slog.LevelInfo},
		{name: "numeric warn", input: "4", want: slog.LevelWarn},
		{name: "numeric error", input: "8", want: slog.LevelError},
		{name: "unknown word", input: "trace", want: slog.LevelInfo},
		{name: "empty", input: "", want: slog.LevelInfo},
		{name: "padded number", input: " 4 ", want: slog.LevelInfo},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseLevel(tc.input); got != tc.want {
				t.Fatalf("parseLevel(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestDaemonConfigValidation(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		env   map[string]string
		want  string
		valid bool
		quiet bool
	}{
		{
			name: "missing DSN",
			args: []string{"-jwt-secret", daemonJWTSecret},
			want: "DSN is required",
		},
		{
			name:  "empty DSN from env keeps flag",
			args:  []string{"-dsn", "dsn-value", "-jwt-secret", daemonJWTSecret},
			env:   map[string]string{"GOPHKEEPER_DSN": ""},
			valid: true,
		},
		{
			name: "missing JWT secret",
			args: []string{"-dsn", "dsn-value"},
			want: "JWT secret must be at least 32 bytes",
		},
		{
			name: "short JWT secret from env",
			args: validDaemonArgs(),
			env:  map[string]string{"GOPHKEEPER_JWT_SECRET": "short"},
			want: "JWT secret must be at least 32 bytes",
		},
		{
			name: "incomplete TLS pair",
			args: append(validDaemonArgs(), "-tls-cert", "cert.pem"),
			want: "TLS certificate and key must be provided together",
		},
		{
			name: "incomplete TLS pair from env",
			args: validDaemonArgs(),
			env:  map[string]string{"GOPHKEEPER_TLS_KEY": "key.pem"},
			want: "TLS certificate and key must be provided together",
		},
		{
			name: "invalid log level",
			args: append(validDaemonArgs(), "-log-level", "trace"),
			want: "unknown log level",
		},
		{
			name:  "invalid flag",
			args:  []string{"-unknown"},
			want:  "parse server flags",
			quiet: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearDaemonEnv(t)
			if tc.quiet {
				discardFlagOutput(t)
			}
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			cfg, err := config.LoadServer(tc.args)
			if tc.valid {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if cfg.DSN != "dsn-value" {
					t.Fatalf("DSN = %q, want dsn-value", cfg.DSN)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got config %+v", tc.want, cfg)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestDaemonConfigFromEnvAndFlags(t *testing.T) {
	clearDaemonEnv(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	for _, path := range []string{cert, key} {
		if err := os.WriteFile(path, []byte("placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GOPHKEEPER_ADDR", "127.0.0.1:9443")
	t.Setenv("GOPHKEEPER_JWT_SECRET", daemonJWTSecret)
	t.Setenv("GOPHKEEPER_TLS_CERT", cert)
	t.Setenv("GOPHKEEPER_TLS_KEY", key)
	t.Setenv("GOPHKEEPER_LOG_LEVEL", "error")
	cfg, err := config.LoadServer([]string{"-dsn", "dsn-flag", "-addr", ":8080", "-log-level", "debug"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DSN != "dsn-flag" || cfg.Addr != "127.0.0.1:9443" || cfg.LogLevel != "error" {
		t.Fatalf("unexpected daemon config: %+v", cfg)
	}
	if cfg.TLSCert != cert || cfg.TLSKey != key {
		t.Fatalf("unexpected TLS paths: %q %q", cfg.TLSCert, cfg.TLSKey)
	}
	if parseLevel(cfg.LogLevel) != slog.LevelError {
		t.Fatalf("parsed level = %v, want error", parseLevel(cfg.LogLevel))
	}
}
