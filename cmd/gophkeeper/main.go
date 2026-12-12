// Command gophkeeper is the CLI and TUI client for GophKeeper.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/voidrunr/gophkeeper/internal/buildinfo"
	"github.com/voidrunr/gophkeeper/internal/client/core"
	"github.com/voidrunr/gophkeeper/internal/client/tui"
	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	cfg := config.DefaultClient()
	global := flag.NewFlagSet("gophkeeper", flag.ContinueOnError)
	global.SetOutput(stderr)
	var showVersion bool
	global.StringVar(&cfg.Server, "server", cfg.Server, "server address")
	global.StringVar(&cfg.Transport, "transport", cfg.Transport, "transport: grpc or http")
	global.StringVar(&cfg.Dir, "dir", cfg.Dir, "vault directory")
	global.BoolVar(&cfg.TLS, "tls", cfg.TLS, "use TLS")
	global.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "network operation timeout")
	global.BoolVar(&showVersion, "version", false, "print build information")
	if err := global.Parse(args); err != nil {
		return err
	}
	if showVersion {
		fmt.Fprintln(stdout, buildinfo.Get())
		return nil
	}
	rest := global.Args()
	if len(rest) == 0 {
		usage(stdout)
		return nil
	}
	if err := cfg.ApplyEnv(); err != nil {
		return err
	}

	client, err := core.New(cfg)
	if err != nil {
		return err
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), cfg.TimeoutOrDefault())
	defer cancel()

	switch rest[0] {
	case "help":
		usage(stdout)
		return nil
	case "register":
		return runRegister(ctx, client, rest[1:], stdout, stderr)
	case "login":
		return runLogin(ctx, client, rest[1:], stdout, stderr)
	case "logout":
		return runLogout(ctx, client, rest[1:], stderr)
	case "list":
		return runList(client, rest[1:], stderr, stdout)
	case "get":
		return runGet(client, rest[1:], stderr, stdout)
	case "add":
		return runPut(ctx, client, rest[1:], false, stderr, stdout)
	case "update":
		return runPut(ctx, client, rest[1:], true, stderr, stdout)
	case "delete":
		return runDelete(client, rest[1:], stderr, stdout)
	case "sync":
		return runSync(ctx, client, rest[1:], stderr, stdout)
	case "otp":
		return runOTP(client, rest[1:], stderr, stdout)
	case "status":
		return runStatus(client, rest[1:], stderr, stdout)
	case "tui":
		return tui.Run(client)
	default:
		return fmt.Errorf("unknown command %q", rest[0])
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "gophkeeper [-server addr] [-transport grpc|http] [-dir path] [-tls] <command> [flags]")
	fmt.Fprintln(w, "commands: register, login, logout, list, get, add, update, delete, sync, otp, status, tui, help")
}

func runRegister(ctx context.Context, client *core.Core, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	fs.SetOutput(stderr)
	login := fs.String("login", "", "account login")
	password := fs.String("password", "", "vault password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *login == "" {
		return errors.New("-login is required")
	}
	secret, err := passwordValue(*password, stderr)
	if err != nil {
		return err
	}
	if err = client.Open(secret); err != nil {
		return err
	}
	if err = client.Register(ctx, *login, secret); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "registered")
	return nil
}

func runLogin(ctx context.Context, client *core.Core, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	login := fs.String("login", "", "account login")
	password := fs.String("password", "", "vault password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	secret, err := passwordValue(*password, stderr)
	if err != nil {
		return err
	}
	if err = client.Open(secret); err != nil {
		return err
	}
	if err = client.Login(ctx, *login, secret); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "logged in")
	return nil
}

func runLogout(ctx context.Context, client *core.Core, args []string, stderr io.Writer) error {
	password, err := vaultPassword(args, "logout", stderr)
	if err != nil {
		return err
	}
	if err = client.Open(password); err != nil {
		return err
	}
	return client.Logout(ctx)
}

func runList(client *core.Core, args []string, stderr, stdout io.Writer) error {
	password, err := vaultPassword(args, "list", stderr)
	if err != nil {
		return err
	}
	if err = client.Open(password); err != nil {
		return err
	}
	entries := client.List()
	writer := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(writer, "ID\tKIND\tTITLE\tUPDATED")
	for _, entry := range entries {
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", entry.ID, entry.Payload.Kind, entry.Payload.Title, entry.UpdatedAt.Format(time.RFC3339))
	}
	return writer.Flush()
}

func runGet(client *core.Core, args []string, stderr, stdout io.Writer) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "secret ID")
	password := fs.String("password", "", "vault password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("-id is required")
	}
	secret, err := passwordValue(*password, stderr)
	if err != nil {
		return err
	}
	if err = client.Open(secret); err != nil {
		return err
	}
	entry, err := client.Get(*id)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(entry.Payload, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(raw))
	return nil
}

type payloadFlags struct {
	kind           string
	title          string
	metadata       string
	login          string
	secretPassword string
	text           string
	file           string
	cardNumber     string
	cardHolder     string
	cardExpiry     string
	cardCVV        string
	cardBank       string
	otpSecret      string
	otpAlgorithm   string
	otpDigits      int
	otpPeriod      int
	otpCounter     uint64
}

func (p *payloadFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&p.kind, "kind", "", "secret kind: credential, text, binary, card or otp")
	fs.StringVar(&p.title, "title", "", "secret title")
	fs.StringVar(&p.metadata, "metadata", "", "optional metadata")
	fs.StringVar(&p.login, "login", "", "credential login")
	fs.StringVar(&p.secretPassword, "secret-password", "", "credential password")
	fs.StringVar(&p.text, "text", "", "text note")
	fs.StringVar(&p.file, "file", "", "file to store as binary secret")
	fs.StringVar(&p.cardNumber, "card-number", "", "card number")
	fs.StringVar(&p.cardHolder, "card-holder", "", "card holder")
	fs.StringVar(&p.cardExpiry, "card-expiry", "", "card expiry")
	fs.StringVar(&p.cardCVV, "card-cvv", "", "card CVV")
	fs.StringVar(&p.cardBank, "card-bank", "", "card bank name")
	fs.StringVar(&p.otpSecret, "otp-secret", "", "base32 OTP secret")
	fs.StringVar(&p.otpAlgorithm, "otp-algorithm", "SHA1", "OTP algorithm: SHA1, SHA256 or SHA512")
	fs.IntVar(&p.otpDigits, "otp-digits", 6, "OTP digit count")
	fs.IntVar(&p.otpPeriod, "otp-period", 30, "TOTP period in seconds; 0 selects HOTP")
	fs.Uint64Var(&p.otpCounter, "otp-counter", 0, "initial HOTP counter")
}

func (p *payloadFlags) build() (domain.Payload, error) {
	kind, err := domain.ParseSecretKind(p.kind)
	if err != nil {
		return domain.Payload{}, err
	}
	if p.title == "" {
		return domain.Payload{}, errors.New("-title is required")
	}
	payload := domain.Payload{Kind: kind, Title: p.title, Metadata: p.metadata}
	switch kind {
	case domain.KindCredential:
		if p.login == "" || p.secretPassword == "" {
			return domain.Payload{}, errors.New("credential secrets require -login and -secret-password")
		}
		payload.Login = p.login
		payload.Password = p.secretPassword
	case domain.KindText:
		if p.text == "" {
			return domain.Payload{}, errors.New("text secrets require -text")
		}
		payload.Text = p.text
	case domain.KindBinary:
		if p.file == "" {
			return domain.Payload{}, errors.New("binary secrets require -file")
		}
		payload.Binary, err = os.ReadFile(p.file)
		if err != nil {
			return domain.Payload{}, err
		}
	case domain.KindCard:
		if p.cardNumber == "" || p.cardHolder == "" || p.cardExpiry == "" || p.cardCVV == "" {
			return domain.Payload{}, errors.New("card secrets require -card-number, -card-holder, -card-expiry and -card-cvv")
		}
		payload.Card = &domain.Card{
			Number: p.cardNumber, Holder: p.cardHolder,
			Expiry: p.cardExpiry, CVV: p.cardCVV, BankName: p.cardBank,
		}
	case domain.KindOTP:
		if p.otpSecret == "" {
			return domain.Payload{}, errors.New("OTP secrets require -otp-secret")
		}
		payload.OTP = &domain.OTP{
			Secret: p.otpSecret, Algorithm: p.otpAlgorithm,
			Digits: p.otpDigits, Period: p.otpPeriod, Counter: p.otpCounter,
		}
	}
	return payload, nil
}

func runPut(ctx context.Context, client *core.Core, args []string, update bool, stderr, stdout io.Writer) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var flags payloadFlags
	flags.bind(fs)
	id := fs.String("id", "", "secret ID (required for update)")
	password := fs.String("password", "", "vault password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if update && *id == "" {
		return errors.New("-id is required for update")
	}
	payload, err := flags.build()
	if err != nil {
		return err
	}
	secret, err := passwordValue(*password, stderr)
	if err != nil {
		return err
	}
	if err = client.Open(secret); err != nil {
		return err
	}
	if update {
		if _, err = client.Update(ctx, *id, payload); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "updated")
		return nil
	}
	entry, err := client.Put(ctx, payload)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, entry.ID)
	return nil
}

func runDelete(client *core.Core, args []string, stderr, stdout io.Writer) error {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "secret ID")
	password := fs.String("password", "", "vault password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("-id is required")
	}
	secret, err := passwordValue(*password, stderr)
	if err != nil {
		return err
	}
	if err = client.Open(secret); err != nil {
		return err
	}
	if err = client.Delete(context.Background(), *id); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "deleted")
	return nil
}

func runSync(ctx context.Context, client *core.Core, args []string, stderr, stdout io.Writer) error {
	password, err := vaultPassword(args, "sync", stderr)
	if err != nil {
		return err
	}
	if err = client.Open(password); err != nil {
		return err
	}
	if err = client.Sync(ctx); err != nil {
		var incomplete *core.SyncIncompleteError
		if errors.As(err, &incomplete) {
			fmt.Fprintf(stderr, "synced with %d unsynced entries: %v\n", len(incomplete.Failures), err)
		}
		return err
	}
	fmt.Fprintln(stdout, "synced")
	return nil
}

func runOTP(client *core.Core, args []string, stderr, stdout io.Writer) error {
	fs := flag.NewFlagSet("otp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "secret ID")
	password := fs.String("password", "", "vault password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("-id is required")
	}
	secret, err := passwordValue(*password, stderr)
	if err != nil {
		return err
	}
	if err = client.Open(secret); err != nil {
		return err
	}
	code, err := client.OTP(*id)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, code)
	return nil
}

func runStatus(client *core.Core, args []string, stderr, stdout io.Writer) error {
	password, err := vaultPassword(args, "status", stderr)
	if err != nil {
		return err
	}
	if err = client.Open(password); err != nil {
		return err
	}
	status := client.Status()
	fmt.Fprintf(stdout, "login=%s entries=%d dirty=%d cursor=%d vault=%s\n",
		status.Login, status.Entries, status.Dirty, status.Cursor, status.VaultPath)
	return nil
}

func vaultPassword(args []string, command string, stderr io.Writer) (string, error) {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	password := fs.String("password", "", "vault password")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	return passwordValue(*password, stderr)
}

func passwordValue(value string, stderr io.Writer) (string, error) {
	if value != "" {
		return value, nil
	}
	fmt.Fprint(stderr, "Password: ")
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}
