package main

import (
	"bytes"
	"encoding/base64"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/voidrunr/gophkeeper/internal/client/store"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

func cliEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GOPHKEEPER_SERVER", "")
	t.Setenv("GOPHKEEPER_TRANSPORT", "")
	t.Setenv("GOPHKEEPER_CLIENT_DIR", "")
	t.Setenv("GOPHKEEPER_TLS", "")
}

func cliArgs(dir string, args ...string) []string {
	return append([]string{"-transport", "http", "-server", "127.0.0.1:1", "-dir", dir}, args...)
}

func runCLI(t *testing.T, dir string, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := run(cliArgs(dir, args...), &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func seedVault(t *testing.T, dir string) {
	t.Helper()
	local, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := crypto.NewDataKey()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := crypto.NewSalt(crypto.SaltSize)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, nonce, err := crypto.WrapKey(dataKey, crypto.DeriveKey("vault-password", salt))
	if err != nil {
		t.Fatal(err)
	}
	state := store.State{
		ClientID:   "test-client",
		Login:      "user",
		KDFSalt:    salt,
		WrappedKey: wrapped,
		WrapNonce:  nonce,
		Entries:    make(map[string]domain.Entry),
		Dirty:      make(map[string]bool),
	}
	if err = local.Save("vault-password", state, dataKey); err != nil {
		t.Fatal(err)
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-version"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "version=") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}
}

func TestRunUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(nil, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "commands:") {
		t.Fatalf("unexpected usage output: %q", stdout.String())
	}
}

func TestRunUnknownCommand(t *testing.T) {
	cliEnv(t)
	var stdout, stderr bytes.Buffer
	if err := run(cliArgs(t.TempDir(), "bogus"), &stdout, &stderr); err == nil {
		t.Fatal("unknown command must fail")
	} else if err.Error() != `unknown command "bogus"` {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunHelpCommand(t *testing.T) {
	cliEnv(t)
	stdout, _, err := runCLI(t, t.TempDir(), "help")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "commands: register") {
		t.Fatalf("unexpected help output: %q", stdout)
	}
}

func TestRunFlagErrors(t *testing.T) {
	cliEnv(t)
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"unknown global flag", []string{"-missing"}, "flag provided but not defined"},
		{"unknown command flag", cliArgs(dir, "list", "-missing"), "flag provided but not defined"},
		{"invalid transport", []string{"-transport", "bogus", "-dir", dir, "list", "-password", "vault-password"}, "unknown transport"},
		{"invalid otp digits", cliArgs(dir, "add", "-otp-digits", "nope"), "invalid value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := run(tc.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunInvalidVaultDir(t *testing.T) {
	cliEnv(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := runCLI(t, file, "status", "-password", "vault-password")
	if err == nil || !strings.Contains(err.Error(), "create client directory") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunStatus(t *testing.T) {
	cliEnv(t)
	dir := t.TempDir()
	stdout, _, err := runCLI(t, dir, "status", "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"login=", "entries=0", "dirty=0", "cursor=0", "vault=" + filepath.Join(dir, "vault.json")} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("status %q missing %q", stdout, want)
		}
	}
}

func TestRunLocalSecretFlow(t *testing.T) {
	cliEnv(t)
	dir := t.TempDir()
	seedVault(t, dir)

	out, _, err := runCLI(t, dir, "add", "-kind", "text", "-title", "Note", "-text", "Body", "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(out)
	if len(id) != 36 {
		t.Fatalf("unexpected id %q", id)
	}

	out, _, err = runCLI(t, dir, "list", "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "KIND") || !strings.Contains(out, "text") || !strings.Contains(out, "Note") {
		t.Fatalf("list did not show the entry: %q", out)
	}

	out, _, err = runCLI(t, dir, "get", "-id", id, "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"kind": "text"`, `"title": "Note"`, `"text": "Body"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("get %q missing %q", out, want)
		}
	}

	out, _, err = runCLI(t, dir, "update", "-id", id, "-kind", "text", "-title", "Updated", "-text", "Changed", "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "updated" {
		t.Fatalf("unexpected update output: %q", out)
	}

	out, _, err = runCLI(t, dir, "get", "-id", id, "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"title": "Updated"`) || !strings.Contains(out, `"text": "Changed"`) {
		t.Fatalf("update was not persisted: %q", out)
	}

	_, _, err = runCLI(t, dir, "otp", "-id", id, "-password", "vault-password")
	if err == nil || !strings.Contains(err.Error(), "not an OTP entry") {
		t.Fatalf("unexpected otp error: %v", err)
	}

	out, _, err = runCLI(t, dir, "delete", "-id", id, "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "deleted" {
		t.Fatalf("unexpected delete output: %q", out)
	}

	out, _, err = runCLI(t, dir, "list", "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Updated") {
		t.Fatalf("deleted entry is still listed: %q", out)
	}
}

func TestRunAddAllKinds(t *testing.T) {
	cliEnv(t)
	binaryPath := filepath.Join(t.TempDir(), "blob.bin")
	binaryData := []byte("binary payload")
	if err := os.WriteFile(binaryPath, binaryData, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "credential",
			args: []string{"-kind", "credential", "-title", "Mail", "-login", "user", "-secret-password", "pass"},
			want: []string{`"kind": "credential"`, `"login": "user"`, `"password": "pass"`},
		},
		{
			name: "binary",
			args: []string{"-kind", "binary", "-title", "Blob", "-file", binaryPath},
			want: []string{`"kind": "binary"`, `"binary": "` + base64.StdEncoding.EncodeToString(binaryData) + `"`},
		},
		{
			name: "card",
			args: []string{"-kind", "card", "-title", "Card", "-card-number", "4111111111111111", "-card-holder", "A B", "-card-expiry", "12/30", "-card-cvv", "123", "-card-bank", "Bank"},
			want: []string{`"kind": "card"`, `"number": "4111111111111111"`, `"holder": "A B"`, `"bank_name": "Bank"`},
		},
		{
			name: "otp",
			args: []string{"-kind", "otp", "-title", "Token", "-otp-secret", "JBSWY3DPEHPK3PXP", "-otp-algorithm", "SHA256", "-otp-digits", "8", "-otp-period", "60", "-otp-counter", "3"},
			want: []string{`"kind": "otp"`, `"algorithm": "SHA256"`, `"digits": 8`, `"period": 60`, `"counter": 3`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			seedVault(t, dir)
			out, _, err := runCLI(t, dir, append([]string{"add", "-password", "vault-password"}, tc.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			id := strings.TrimSpace(out)
			if len(id) != 36 {
				t.Fatalf("unexpected id %q", id)
			}
			out, _, err = runCLI(t, dir, "get", "-id", id, "-password", "vault-password")
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Fatalf("get %q missing %q", out, want)
				}
			}
		})
	}
}

func TestRunOTPCommand(t *testing.T) {
	cliEnv(t)
	dir := t.TempDir()
	seedVault(t, dir)
	out, _, err := runCLI(t, dir, "add", "-kind", "otp", "-title", "Token", "-otp-secret", "JBSWY3DPEHPK3PXP", "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(out)
	out, _, err = runCLI(t, dir, "otp", "-id", id, "-password", "vault-password")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSpace(out)
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatalf("unexpected otp code %q", code)
	}
}

func TestRunValidationErrors(t *testing.T) {
	cliEnv(t)
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"register needs login", []string{"register", "-password", "vault-password"}, "-login is required"},
		{"get needs id", []string{"get", "-password", "vault-password"}, "-id is required"},
		{"delete needs id", []string{"delete", "-password", "vault-password"}, "-id is required"},
		{"otp needs id", []string{"otp", "-password", "vault-password"}, "-id is required"},
		{"update needs id", []string{"update", "-kind", "text", "-title", "T", "-text", "X", "-password", "vault-password"}, "-id is required for update"},
		{"unknown kind", []string{"add", "-kind", "bogus", "-title", "T", "-password", "vault-password"}, "unknown secret kind"},
		{"missing title", []string{"add", "-kind", "text", "-password", "vault-password"}, "-title is required"},
		{"credential fields", []string{"add", "-kind", "credential", "-title", "T", "-password", "vault-password"}, "credential secrets require"},
		{"text field", []string{"add", "-kind", "text", "-title", "T", "-password", "vault-password"}, "text secrets require"},
		{"binary field", []string{"add", "-kind", "binary", "-title", "T", "-password", "vault-password"}, "binary secrets require"},
		{"binary read error", []string{"add", "-kind", "binary", "-title", "T", "-file", missing, "-password", "vault-password"}, "no such file"},
		{"card fields", []string{"add", "-kind", "card", "-title", "T", "-password", "vault-password"}, "card secrets require"},
		{"otp field", []string{"add", "-kind", "otp", "-title", "T", "-password", "vault-password"}, "OTP secrets require"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runCLI(t, dir, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunPendingOperationsWithoutServer(t *testing.T) {
	cliEnv(t)
	fresh := t.TempDir()
	seeded := t.TempDir()
	seedVault(t, seeded)
	cases := []struct {
		name string
		dir  string
		args []string
		want string
	}{
		{"login without login", fresh, []string{"login", "-password", "vault-password"}, "login and password are required"},
		{"logout without token", fresh, []string{"logout", "-password", "vault-password"}, "no refresh token"},
		{"sync without key", fresh, []string{"sync", "-password", "vault-password"}, "no data key"},
		{"logout on seeded vault", seeded, []string{"logout", "-password", "vault-password"}, "no refresh token"},
		{"register on seeded vault", seeded, []string{"register", "-login", "user", "-password", "vault-password"}, "a local vault already exists"},
		{"login with wrong password", seeded, []string{"login", "-login", "user", "-password", "wrong"}, "unlock vault"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runCLI(t, tc.dir, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunBadVaultPassword(t *testing.T) {
	cliEnv(t)
	dir := t.TempDir()
	seedVault(t, dir)
	_, _, err := runCLI(t, dir, "list", "-password", "wrong")
	if err == nil || !strings.Contains(err.Error(), "unlock vault") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPayloadFlagsBuildDefaults(t *testing.T) {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	var flags payloadFlags
	flags.bind(fs)
	if err := fs.Parse([]string{"-kind", "otp", "-title", "Token", "-otp-secret", "JBSWY3DPEHPK3PXP"}); err != nil {
		t.Fatal(err)
	}
	payload, err := flags.build()
	if err != nil {
		t.Fatal(err)
	}
	if payload.OTP == nil || payload.OTP.Algorithm != "SHA1" || payload.OTP.Digits != 6 || payload.OTP.Period != 30 || payload.OTP.Counter != 0 {
		t.Fatalf("unexpected otp defaults: %+v", payload.OTP)
	}
}

func TestPasswordValueFromFlag(t *testing.T) {
	var stderr bytes.Buffer
	value, err := passwordValue("secret", &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if value != "secret" || stderr.Len() != 0 {
		t.Fatalf("value = %q, stderr = %q", value, stderr.String())
	}
}

func TestVaultPasswordParsing(t *testing.T) {
	var stderr bytes.Buffer
	value, err := vaultPassword([]string{"-password", "pw"}, "list", &stderr)
	if err != nil || value != "pw" {
		t.Fatalf("value = %q, err = %v", value, err)
	}
	if _, err = vaultPassword([]string{"-bad"}, "list", &stderr); err == nil {
		t.Fatal("bad flag must fail")
	}
}

func TestPasswordValueWithoutTerminal(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdin
	os.Stdin = read
	t.Cleanup(func() {
		os.Stdin = original
		_ = read.Close()
		_ = write.Close()
	})
	var stderr bytes.Buffer
	if _, err = passwordValue("", &stderr); err == nil {
		t.Fatal("reading a password from a pipe must fail")
	}
	if !strings.Contains(stderr.String(), "Password: ") || !strings.Contains(stderr.String(), "\n") {
		t.Fatalf("unexpected prompt: %q", stderr.String())
	}
}
