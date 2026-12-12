package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testJWTSecret = "0123456789abcdef0123456789abcdef"

func clearServerEnv(t *testing.T) {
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

func validServerArgs() []string {
	return []string{"-dsn", "dsn-value", "-jwt-secret", testJWTSecret}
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

func TestDefaultServer(t *testing.T) {
	cfg := DefaultServer()
	if cfg.Addr != ":8080" || cfg.DSN != "" || cfg.JWTSecret != "" || cfg.TLSCert != "" || cfg.TLSKey != "" || cfg.LogLevel != "info" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadServerFlags(t *testing.T) {
	clearServerEnv(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	for _, path := range []string{cert, key} {
		if err := os.WriteFile(path, []byte("placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{
		"-addr", "127.0.0.1:8443",
		"-dsn", "dsn-from-flag",
		"-jwt-secret", testJWTSecret,
		"-tls-cert", cert,
		"-tls-key", key,
		"-log-level", "warn",
	}
	cfg, err := LoadServer(args)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "127.0.0.1:8443" || cfg.DSN != "dsn-from-flag" || cfg.JWTSecret != testJWTSecret {
		t.Fatalf("unexpected flags applied: %+v", cfg)
	}
	if cfg.TLSCert != cert || cfg.TLSKey != key || cfg.LogLevel != "warn" {
		t.Fatalf("unexpected TLS or log settings: %+v", cfg)
	}
}

func TestLoadServerEnvOverridesFlags(t *testing.T) {
	clearServerEnv(t)
	t.Setenv("GOPHKEEPER_ADDR", " 0.0.0.0:9000 ")
	t.Setenv("GOPHKEEPER_DSN", " dsn-from-env ")
	t.Setenv("GOPHKEEPER_JWT_SECRET", " "+strings.Repeat("s", 32)+" ")
	t.Setenv("GOPHKEEPER_TLS_CERT", " cert-from-env ")
	t.Setenv("GOPHKEEPER_TLS_KEY", " key-from-env ")
	t.Setenv("GOPHKEEPER_LOG_LEVEL", " error ")
	args := append(validServerArgs(), "-addr", ":1111", "-tls-cert", "cert-from-flag", "-tls-key", "key-from-flag", "-log-level", "debug")
	cfg, err := LoadServer(args)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "0.0.0.0:9000" || cfg.DSN != "dsn-from-env" {
		t.Fatalf("address or DSN not overridden: %+v", cfg)
	}
	if cfg.JWTSecret != strings.Repeat("s", 32) {
		t.Fatalf("JWT secret not trimmed: %q", cfg.JWTSecret)
	}
	if cfg.TLSCert != "cert-from-env" || cfg.TLSKey != "key-from-env" || cfg.LogLevel != "error" {
		t.Fatalf("TLS or log settings not overridden: %+v", cfg)
	}
}

func TestLoadServerEnvOnly(t *testing.T) {
	clearServerEnv(t)
	t.Setenv("GOPHKEEPER_DSN", "dsn-env")
	t.Setenv("GOPHKEEPER_JWT_SECRET", testJWTSecret)
	cfg, err := LoadServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DSN != "dsn-env" || cfg.JWTSecret != testJWTSecret {
		t.Fatalf("unexpected env-only config: %+v", cfg)
	}
	if cfg.Addr != ":8080" || cfg.LogLevel != "info" {
		t.Fatalf("defaults lost with env-only config: %+v", cfg)
	}
}

func TestLoadServerValidation(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		env   map[string]string
		want  string
		quiet bool
	}{
		{
			name: "missing DSN",
			args: []string{"-jwt-secret", testJWTSecret},
			want: "DSN is required",
		},
		{
			name: "short JWT secret",
			args: []string{"-dsn", "dsn-value", "-jwt-secret", "short"},
			want: "JWT secret must be at least 32 bytes",
		},
		{
			name: "missing JWT secret",
			args: []string{"-dsn", "dsn-value"},
			want: "JWT secret must be at least 32 bytes",
		},
		{
			name: "short JWT secret from env",
			args: validServerArgs(),
			env:  map[string]string{"GOPHKEEPER_JWT_SECRET": "short"},
			want: "JWT secret must be at least 32 bytes",
		},
		{
			name: "certificate without key",
			args: append(validServerArgs(), "-tls-cert", "cert.pem"),
			want: "TLS certificate and key must be provided together",
		},
		{
			name: "key without certificate",
			args: append(validServerArgs(), "-tls-key", "key.pem"),
			want: "TLS certificate and key must be provided together",
		},
		{
			name: "key from env without certificate",
			args: validServerArgs(),
			env:  map[string]string{"GOPHKEEPER_TLS_KEY": "key.pem"},
			want: "TLS certificate and key must be provided together",
		},
		{
			name: "unknown log level",
			args: append(validServerArgs(), "-log-level", "trace"),
			want: "unknown log level",
		},
		{
			name: "unknown log level from env",
			args: validServerArgs(),
			env:  map[string]string{"GOPHKEEPER_LOG_LEVEL": "verbose"},
			want: "unknown log level",
		},
		{
			name:  "unknown flag",
			args:  []string{"-unknown"},
			want:  "parse server flags",
			quiet: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearServerEnv(t)
			if tc.quiet {
				discardFlagOutput(t)
			}
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			cfg, err := LoadServer(tc.args)
			if err == nil {
				t.Fatalf("expected error containing %q, got config %+v", tc.want, cfg)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
			if cfg.Addr != "" || cfg.DSN != "" || cfg.JWTSecret != "" || cfg.TLSCert != "" || cfg.TLSKey != "" || cfg.LogLevel != "" {
				t.Fatalf("nonzero config returned on error: %+v", cfg)
			}
		})
	}
}

func TestLoadServerLogLevels(t *testing.T) {
	for _, level := range []string{"debug", "info", "warn", "error"} {
		t.Run(level, func(t *testing.T) {
			clearServerEnv(t)
			args := append(validServerArgs(), "-log-level", level)
			cfg, err := LoadServer(args)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.LogLevel != level {
				t.Fatalf("log level = %q, want %q", cfg.LogLevel, level)
			}
		})
	}
}

func TestDefaultClient(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := DefaultClient()
	if cfg.Server != "localhost:8080" || cfg.Transport != "grpc" || cfg.Dir != filepath.Join(home, ".gophkeeper") || cfg.TLS {
		t.Fatalf("unexpected client defaults: %+v", cfg)
	}
	if cfg.Timeout != DefaultClientTimeout {
		t.Fatalf("timeout = %v, want %v", cfg.Timeout, DefaultClientTimeout)
	}
}

func TestClientConfigTimeoutOrDefault(t *testing.T) {
	if got := (ClientConfig{}).TimeoutOrDefault(); got != DefaultClientTimeout {
		t.Fatalf("unset timeout = %v, want %v", got, DefaultClientTimeout)
	}
	if got := (ClientConfig{Timeout: -time.Second}).TimeoutOrDefault(); got != DefaultClientTimeout {
		t.Fatalf("negative timeout = %v, want %v", got, DefaultClientTimeout)
	}
	if got := (ClientConfig{Timeout: 2 * time.Second}).TimeoutOrDefault(); got != 2*time.Second {
		t.Fatalf("timeout = %v, want 2s", got)
	}
}

func TestClientConfigValidate(t *testing.T) {
	tests := []struct {
		name      string
		transport string
		timeout   time.Duration
		wantErr   string
	}{
		{name: "grpc", transport: "grpc"},
		{name: "http", transport: "http"},
		{name: "empty", transport: "", wantErr: "unknown transport"},
		{name: "uppercase", transport: "GRPC", wantErr: "unknown transport"},
		{name: "unknown", transport: "websocket", wantErr: "unknown transport"},
		{name: "zero timeout", transport: "http", timeout: 0},
		{name: "negative timeout", transport: "http", timeout: -time.Second, wantErr: "timeout must not be negative"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := (ClientConfig{Transport: tc.transport, Timeout: tc.timeout}).Validate()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClientConfigApplyEnv(t *testing.T) {
	clearClientEnv(t)
	t.Setenv("GOPHKEEPER_SERVER", "server.example:9443")
	t.Setenv("GOPHKEEPER_TRANSPORT", "http")
	t.Setenv("GOPHKEEPER_CLIENT_DIR", "/tmp/client-state")
	t.Setenv("GOPHKEEPER_TLS", "TRUE")
	t.Setenv("GOPHKEEPER_TIMEOUT", "5s")
	cfg := DefaultClient()
	if err := cfg.ApplyEnv(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "server.example:9443" || cfg.Transport != "http" || cfg.Dir != "/tmp/client-state" {
		t.Fatalf("unexpected client env config: %+v", cfg)
	}
	if !cfg.TLS {
		t.Fatal("TLS not enabled from env")
	}
	if cfg.Timeout != 5*time.Second {
		t.Fatalf("timeout = %v, want 5s", cfg.Timeout)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestClientConfigApplyEnvInvalidTimeout(t *testing.T) {
	clearClientEnv(t)
	t.Setenv("GOPHKEEPER_TIMEOUT", "soon")
	cfg := DefaultClient()
	if err := cfg.ApplyEnv(); err == nil || !strings.Contains(err.Error(), "GOPHKEEPER_TIMEOUT") {
		t.Fatalf("error = %v, want GOPHKEEPER_TIMEOUT", err)
	}
}

func TestClientConfigApplyEnvEmpty(t *testing.T) {
	clearClientEnv(t)
	cfg := ClientConfig{Server: "localhost:8080", Transport: "grpc", Dir: "/state", TLS: true, Timeout: 7 * time.Second}
	if err := cfg.ApplyEnv(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "localhost:8080" || cfg.Transport != "grpc" || cfg.Dir != "/state" || !cfg.TLS || cfg.Timeout != 7*time.Second {
		t.Fatalf("empty env changed config: %+v", cfg)
	}
}

func clearClientEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"GOPHKEEPER_SERVER",
		"GOPHKEEPER_TRANSPORT",
		"GOPHKEEPER_CLIENT_DIR",
		"GOPHKEEPER_TLS",
		"GOPHKEEPER_TIMEOUT",
	} {
		t.Setenv(key, "")
	}
}

func TestApplyEnv(t *testing.T) {
	const key = "GOPHKEEPER_TEST_STRING"
	tests := []struct {
		name     string
		value    string
		initial  string
		expected string
	}{
		{name: "unset", value: "", initial: "original", expected: "original"},
		{name: "plain", value: "value", initial: "original", expected: "value"},
		{name: "trimmed", value: "  value \t", initial: "original", expected: "value"},
		{name: "whitespace only", value: "  ", initial: "original", expected: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)
			dst := tc.initial
			applyEnv(&dst, key)
			if dst != tc.expected {
				t.Fatalf("value = %q, want %q", dst, tc.expected)
			}
		})
	}
}

func TestApplyEnvBool(t *testing.T) {
	const key = "GOPHKEEPER_TEST_BOOL"
	tests := []struct {
		name    string
		value   string
		initial bool
		want    bool
	}{
		{name: "unset keeps true", value: "", initial: true, want: true},
		{name: "unset keeps false", value: "", initial: false, want: false},
		{name: "one", value: "1", initial: false, want: true},
		{name: "t", value: "t", initial: false, want: true},
		{name: "true", value: "true", initial: false, want: true},
		{name: "uppercase", value: "TRUE", initial: false, want: true},
		{name: "padded", value: " \tTrUe ", initial: false, want: true},
		{name: "zero", value: "0", initial: true, want: false},
		{name: "false", value: "false", initial: true, want: false},
		{name: "f", value: "F", initial: true, want: false},
		{name: "yes", value: "yes", initial: true, want: false},
		{name: "whitespace only", value: "  ", initial: true, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)
			dst := tc.initial
			applyEnvBool(&dst, key)
			if dst != tc.want {
				t.Fatalf("value = %v, want %v", dst, tc.want)
			}
		})
	}
}
