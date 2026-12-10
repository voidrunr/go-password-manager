// Package config loads server and client settings from flags and environment variables.
// Environment variables always win over flags, flags over defaults.
package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

// ServerConfig configures the gophkeeperd process.
type ServerConfig struct {
	Addr      string
	DSN       string
	JWTSecret string
	TLSCert   string
	TLSKey    string
	LogLevel  string
}

// DefaultServer returns development defaults for the server.
func DefaultServer() ServerConfig {
	return ServerConfig{
		Addr:     ":8080",
		LogLevel: "info",
	}
}

// LoadServer parses args and applies environment overrides. A missing JWT
// secret is rejected because silently using a development key would be unsafe.
func LoadServer(args []string) (ServerConfig, error) {
	cfg := DefaultServer()
	fs := flag.NewFlagSet("gophkeeperd", flag.ContinueOnError)
	fs.StringVar(&cfg.Addr, "addr", cfg.Addr, "listen address")
	fs.StringVar(&cfg.DSN, "dsn", cfg.DSN, "PostgreSQL DSN (required)")
	fs.StringVar(&cfg.JWTSecret, "jwt-secret", cfg.JWTSecret, "JWT signing secret (at least 32 bytes)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", cfg.TLSCert, "TLS certificate file")
	fs.StringVar(&cfg.TLSKey, "tls-key", cfg.TLSKey, "TLS private key file")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "log level: debug, info, warn or error")
	if err := fs.Parse(args); err != nil {
		return ServerConfig{}, fmt.Errorf("parse server flags: %w", err)
	}
	applyEnv(&cfg.Addr, "GOPHKEEPER_ADDR")
	applyEnv(&cfg.DSN, "GOPHKEEPER_DSN")
	applyEnv(&cfg.JWTSecret, "GOPHKEEPER_JWT_SECRET")
	applyEnv(&cfg.TLSCert, "GOPHKEEPER_TLS_CERT")
	applyEnv(&cfg.TLSKey, "GOPHKEEPER_TLS_KEY")
	applyEnv(&cfg.LogLevel, "GOPHKEEPER_LOG_LEVEL")
	if cfg.DSN == "" {
		return ServerConfig{}, errors.New("DSN is required: pass -dsn or set GOPHKEEPER_DSN")
	}
	if len(cfg.JWTSecret) < 32 {
		return ServerConfig{}, errors.New("JWT secret must be at least 32 bytes: pass -jwt-secret or set GOPHKEEPER_JWT_SECRET")
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return ServerConfig{}, errors.New("TLS certificate and key must be provided together")
	}
	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return ServerConfig{}, fmt.Errorf("unknown log level %q", cfg.LogLevel)
	}
	return cfg, nil
}

// ClientConfig configures the gophkeeper CLI/TUI process.
type ClientConfig struct {
	Server    string
	Transport string
	Dir       string
	TLS       bool
}

// DefaultClient returns development defaults for the client.
func DefaultClient() ClientConfig {
	dir, err := os.UserHomeDir()
	if err != nil {
		dir = "."
	}
	return ClientConfig{
		Server:    "localhost:8080",
		Transport: "grpc",
		Dir:       dir + "/.gophkeeper",
	}
}

// ApplyEnv overrides client fields with GOPHKEEPER_SERVER,
// GOPHKEEPER_TRANSPORT, GOPHKEEPER_CLIENT_DIR and GOPHKEEPER_TLS when present.
func (c *ClientConfig) ApplyEnv() {
	applyEnv(&c.Server, "GOPHKEEPER_SERVER")
	applyEnv(&c.Transport, "GOPHKEEPER_TRANSPORT")
	applyEnv(&c.Dir, "GOPHKEEPER_CLIENT_DIR")
	applyEnvBool(&c.TLS, "GOPHKEEPER_TLS")
}

// Validate checks that the transport is one of the supported values.
func (c ClientConfig) Validate() error {
	switch c.Transport {
	case "grpc", "http":
		return nil
	default:
		return fmt.Errorf("unknown transport %q: expected grpc or http", c.Transport)
	}
}

// applyEnv stores the environment value in dst when the variable is set and non-empty.
func applyEnv(dst *string, key string) {
	if value := os.Getenv(key); value != "" {
		*dst = strings.TrimSpace(value)
	}
}

// applyEnvBool accepts 1, t, true and their case-insensitive variants.
func applyEnvBool(dst *bool, key string) {
	value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if value == "" {
		return
	}
	*dst = value == "1" || value == "t" || value == "true"
}
