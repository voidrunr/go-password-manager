package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/voidrunr/gophkeeper/internal/client/core"
	"github.com/voidrunr/gophkeeper/internal/client/store"
	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

func testClient(t *testing.T) *core.Core {
	t.Helper()
	client, err := core.New(config.ClientConfig{
		Server:    "localhost:1",
		Transport: "http",
		Dir:       t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
	})
	return client
}

func unlockedClient(t *testing.T) *core.Core {
	t.Helper()
	dir := t.TempDir()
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
	client, err := core.New(config.ClientConfig{
		Server:    "localhost:1",
		Transport: "http",
		Dir:       dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
	})
	if err = client.Open("vault-password"); err != nil {
		t.Fatal(err)
	}
	return client
}

func key(value rune) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{value}}
}

func TestFormBuildCredential(t *testing.T) {
	values := map[string]string{
		labelTitle:    "Email",
		labelLogin:    "user",
		labelPassword: "pass",
	}
	form := newFormModel(kindIndexFor(domain.KindCredential), false, "", values, nil)
	payload, err := form.build()
	if err != nil {
		t.Fatal(err)
	}
	if payload.Kind != domain.KindCredential {
		t.Fatalf("kind = %s", payload.Kind)
	}
	if payload.Title != "Email" || payload.Login != "user" || payload.Password != "pass" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestFormSwitchKindKeepsCommonValues(t *testing.T) {
	form := newFormModel(0, false, "", nil, nil)
	form.fields[0].input.SetValue("Token")
	form.syncValues()
	form.setKind(kindIndexFor(domain.KindOTP))
	if form.values[labelTitle] != "Token" {
		t.Fatalf("title lost: %q", form.values[labelTitle])
	}
	if len(form.fields) != 7 {
		t.Fatalf("otp fields = %d", len(form.fields))
	}
}

func TestDashboardEmptyAndFormFlow(t *testing.T) {
	m := newModel(testClient(t))
	m.width = 120
	m.height = 36
	m.screen = screenVault
	m.refresh()

	view := m.View()
	if !strings.Contains(view, "No entries") {
		t.Fatalf("missing empty state: %s", view)
	}

	next, _ := m.Update(key('a'))
	updated, ok := next.(*model)
	if !ok || updated.form == nil {
		t.Fatal("a did not open the form")
	}

	next, _ = updated.Update(tea.KeyMsg{Type: tea.KeyEsc})
	canceled, ok := next.(*model)
	if !ok || canceled.form != nil {
		t.Fatal("escape did not close the form")
	}
}

func TestDetailMasksAndRevealsSecrets(t *testing.T) {
	client := unlockedClient(t)
	_, err := client.Put(context.Background(), domain.Payload{
		Kind:     domain.KindCredential,
		Title:    "Email",
		Login:    "user",
		Password: "super-secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	m := newModel(client)
	m.width = 120
	m.height = 36
	m.screen = screenVault
	m.refresh()

	if view := m.View(); !strings.Contains(view, "********") || strings.Contains(view, "super-secret") {
		t.Fatalf("secret is not masked: %s", view)
	}
	m.reveal = true
	if view := m.View(); !strings.Contains(view, "super-secret") {
		t.Fatalf("secret is not revealed: %s", view)
	}
}

func TestCopySecretOnCtrlC(t *testing.T) {
	cases := []struct {
		name      string
		payload   domain.Payload
		setup     func(*model)
		wantLabel string
		wantValue string
	}{
		{
			name:      "credential password",
			payload:   domain.Payload{Kind: domain.KindCredential, Title: "Login", Password: "super-secret"},
			wantLabel: "Password",
			wantValue: "super-secret",
		},
		{
			name:      "text",
			payload:   domain.Payload{Kind: domain.KindText, Title: "Note", Text: "note body"},
			wantLabel: "Text",
			wantValue: "note body",
		},
		{
			name: "card number from details",
			payload: domain.Payload{Kind: domain.KindCard, Title: "Card", Card: &domain.Card{
				Number: "4111 1111 1111 1111",
				Holder: "USER",
				Expiry: "12/30",
				CVV:    "123",
			}},
			setup:     func(m *model) { m.focus = focusDetail },
			wantLabel: "Card number",
			wantValue: "4111 1111 1111 1111",
		},
		{
			name: "generated otp code",
			payload: domain.Payload{Kind: domain.KindOTP, Title: "OTP", OTP: &domain.OTP{
				Secret: "JBSWY3DPEHPK3PXP",
				Digits: 6,
				Period: 30,
			}},
			setup: func(m *model) {
				m.otpID = "1"
				m.otpCode = "123456"
			},
			wantLabel: "OTP code",
			wantValue: "123456",
		},
		{
			name: "otp secret fallback",
			payload: domain.Payload{Kind: domain.KindOTP, Title: "OTP", OTP: &domain.OTP{
				Secret: "JBSWY3DPEHPK3PXP",
				Digits: 6,
				Period: 30,
			}},
			wantLabel: "OTP secret",
			wantValue: "JBSWY3DPEHPK3PXP",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := vaultModel(t, testClient(t))
			m.entries = []domain.Entry{{ID: "1", Payload: tc.payload}}
			if tc.setup != nil {
				tc.setup(m)
			}
			var copied string
			calls := 0
			m.writeClipboard = func(value string) error {
				calls++
				copied = value
				return nil
			}

			_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
			if cmd != nil {
				t.Fatal("ctrl+c returned a command instead of copying")
			}
			if calls != 1 || copied != tc.wantValue {
				t.Fatalf("copied = %q after %d calls, want %q", copied, calls, tc.wantValue)
			}
			if !strings.Contains(m.notice, tc.wantLabel+" copied") {
				t.Fatalf("notice = %q", m.notice)
			}
		})
	}
}

func TestCopySecretUnavailable(t *testing.T) {
	cases := []struct {
		name    string
		payload domain.Payload
		want    string
	}{
		{name: "binary", payload: domain.Payload{Kind: domain.KindBinary, Title: "File", Binary: []byte("data")}, want: "no copyable secret"},
		{name: "empty password", payload: domain.Payload{Kind: domain.KindCredential, Title: "Login"}, want: "no copyable secret"},
		{name: "empty text", payload: domain.Payload{Kind: domain.KindText, Title: "Note"}, want: "no copyable secret"},
		{name: "missing card", payload: domain.Payload{Kind: domain.KindCard, Title: "Card"}, want: "no copyable secret"},
		{name: "missing otp", payload: domain.Payload{Kind: domain.KindOTP, Title: "OTP"}, want: "no copyable secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := vaultModel(t, testClient(t))
			m.entries = []domain.Entry{{ID: "1", Payload: tc.payload}}
			called := false
			m.writeClipboard = func(string) error {
				called = true
				return nil
			}

			_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
			if cmd != nil {
				t.Fatal("ctrl+c quit instead of reporting an unavailable secret")
			}
			if called {
				t.Fatal("clipboard was called without a copyable secret")
			}
			if !strings.Contains(m.notice, tc.want) {
				t.Fatalf("notice = %q, want %q", m.notice, tc.want)
			}
		})
	}
}

func TestCopySecretWithoutSelection(t *testing.T) {
	m := vaultModel(t, testClient(t))
	called := false
	m.writeClipboard = func(string) error {
		called = true
		return nil
	}

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd != nil {
		t.Fatal("ctrl+c quit without a selected entry")
	}
	if called {
		t.Fatal("clipboard was called without a selected entry")
	}
	if m.notice != "Select an entry first" {
		t.Fatalf("notice = %q", m.notice)
	}
}

func TestCopySecretFailure(t *testing.T) {
	m := vaultModel(t, testClient(t))
	m.entries = []domain.Entry{{ID: "1", Payload: domain.Payload{Kind: domain.KindText, Title: "Note", Text: "body"}}}
	m.writeClipboard = func(string) error {
		return errors.New("no clipboard")
	}

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd != nil {
		t.Fatal("ctrl+c quit after clipboard failure")
	}
	if !strings.Contains(m.notice, "Copy failed: no clipboard") {
		t.Fatalf("notice = %q", m.notice)
	}
	if m.err != "" {
		t.Fatalf("copy failure polluted the error line: %q", m.err)
	}
}

func TestCtrlCQuitsOutsideVaultDashboard(t *testing.T) {
	cases := []struct {
		name  string
		model func(*testing.T) *model
	}{
		{
			name: "auth",
			model: func(t *testing.T) *model {
				return newModel(testClient(t))
			},
		},
		{
			name: "form",
			model: func(t *testing.T) *model {
				m := vaultModel(t, testClient(t))
				m.form = newFormModel(0, false, "", nil, nil)
				return m
			},
		},
		{
			name: "confirm",
			model: func(t *testing.T) *model {
				m := vaultModel(t, testClient(t))
				m.confirm = &confirmModel{id: "1", title: "Note"}
				return m
			},
		},
		{
			name: "busy",
			model: func(t *testing.T) *model {
				m := vaultModel(t, testClient(t))
				m.busy = true
				return m
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.model(t)
			_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
			assertQuit(t, cmd)
		})
	}
}

func TestDeleteConfirmation(t *testing.T) {
	client := unlockedClient(t)
	entry, err := client.Put(context.Background(), domain.Payload{
		Kind:  domain.KindText,
		Title: "Note",
		Text:  "text",
	})
	if err != nil {
		t.Fatal(err)
	}

	m := newModel(client)
	m.width = 120
	m.height = 36
	m.screen = screenVault
	m.refresh()
	m.confirm = &confirmModel{id: entry.ID, title: entry.Payload.Title}

	next, _ := m.Update(key('n'))
	canceled, ok := next.(*model)
	if !ok || canceled.confirm != nil {
		t.Fatal("n did not cancel deletion")
	}

	canceled.confirm = &confirmModel{id: entry.ID, title: entry.Payload.Title}
	next, cmd := canceled.Update(key('y'))
	confirmed, ok := next.(*model)
	if !ok || cmd == nil {
		t.Fatal("y did not start deletion")
	}
	msg, ok := cmd().(doneMsg)
	if !ok {
		t.Fatal("delete command returned an unexpected message")
	}
	if msg.err != nil {
		t.Fatal(msg.err)
	}
	confirmed.applyDone(msg)
	if len(confirmed.entries) != 0 {
		t.Fatalf("entries after delete = %d", len(confirmed.entries))
	}
}

func TestFormSubmitAddsEntry(t *testing.T) {
	client := unlockedClient(t)
	m := newModel(client)
	m.width = 120
	m.height = 36
	m.screen = screenVault
	m.form = newFormModel(kindIndexFor(domain.KindText), false, "", map[string]string{
		labelTitle: "Note",
		labelText:  "Content",
	}, nil)

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	updated, ok := next.(*model)
	if !ok || cmd == nil {
		t.Fatal("enter did not start saving")
	}
	msg, ok := cmd().(doneMsg)
	if !ok {
		t.Fatal("save command returned an unexpected message")
	}
	if msg.err != nil {
		t.Fatal(msg.err)
	}
	updated.applyDone(msg)
	if len(updated.entries) != 1 || updated.entries[0].Payload.Title != "Note" {
		t.Fatalf("entries after save = %+v", updated.entries)
	}
}

func TestOTPKeyGeneratesCode(t *testing.T) {
	client := unlockedClient(t)
	_, err := client.Put(context.Background(), domain.Payload{
		Kind:  domain.KindOTP,
		Title: "Token",
		OTP: &domain.OTP{
			Secret:    "JBSWY3DPEHPK3PXP",
			Algorithm: "SHA1",
			Digits:    6,
			Period:    30,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	m := newModel(client)
	m.width = 120
	m.height = 36
	m.screen = screenVault
	m.refresh()

	next, cmd := m.Update(key('o'))
	updated, ok := next.(*model)
	if !ok || cmd == nil {
		t.Fatal("o did not start OTP generation")
	}
	msg, ok := cmd().(doneMsg)
	if !ok {
		t.Fatal("otp command returned an unexpected message")
	}
	if msg.err != nil {
		t.Fatal(msg.err)
	}
	updated.applyDone(msg)
	if len(updated.otpCode) != 6 {
		t.Fatalf("otp code = %q", updated.otpCode)
	}
	if view := updated.View(); !strings.Contains(view, "Code") {
		t.Fatalf("code is not visible: %s", view)
	}
}

func TestSyncErrorState(t *testing.T) {
	m := newModel(testClient(t))
	m.width = 120
	m.height = 36
	m.screen = screenVault
	m.refresh()

	next, cmd := m.Update(key('s'))
	updated, ok := next.(*model)
	if !ok || cmd == nil {
		t.Fatal("s did not start sync")
	}
	msg, ok := cmd().(doneMsg)
	if !ok {
		t.Fatal("sync command returned an unexpected message")
	}
	updated.applyDone(msg)
	if updated.err == "" {
		t.Fatal("sync error is missing")
	}
	if view := updated.View(); !strings.Contains(view, "s retry") {
		t.Fatalf("error state has no next action: %s", view)
	}
}

func TestAuthModeToggleAndValidation(t *testing.T) {
	m := newModel(testClient(t))
	m.width = 120
	m.height = 36

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	toggled, ok := next.(*model)
	if !ok || toggled.auth.register {
		t.Fatal("ctrl+r did not switch to login mode")
	}

	next, _ = toggled.Update(tea.KeyMsg{Type: tea.KeyEnter})
	validated, ok := next.(*model)
	if !ok || validated.err == "" {
		t.Fatal("empty password was accepted")
	}
}

func vaultModel(t *testing.T, client *core.Core) *model {
	t.Helper()
	m := newModel(client)
	m.width = 120
	m.height = 36
	m.screen = screenVault
	m.refresh()
	return m
}

func assertQuit(t *testing.T, cmd tea.Cmd) {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("command is not a quit command")
	}
}

func runDone(t *testing.T, cmd tea.Cmd) doneMsg {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected command")
	}
	raw := cmd()
	msg, ok := raw.(doneMsg)
	if !ok {
		t.Fatalf("unexpected command result: %#v", raw)
	}
	return msg
}

func TestNewModelFocusModes(t *testing.T) {
	fresh := newModel(testClient(t))
	if !fresh.auth.register || fresh.auth.focus != 0 || !fresh.auth.login.Focused() {
		t.Fatalf("unexpected fresh auth state: %+v", fresh.auth)
	}
	if fresh.screen != screenAuth || fresh.focus != focusList || fresh.notice == "" {
		t.Fatalf("unexpected initial model: %+v", fresh)
	}
	existing := newModel(unlockedClient(t))
	if existing.auth.register || existing.auth.focus != 1 || !existing.auth.password.Focused() {
		t.Fatalf("unexpected existing auth state: %+v", existing.auth)
	}
}

func TestFieldsForEveryKind(t *testing.T) {
	cases := []struct {
		kind   domain.SecretKind
		labels []string
		secret []string
	}{
		{domain.KindCredential, []string{labelTitle, labelMetadata, labelLogin, labelPassword}, []string{labelPassword}},
		{domain.KindText, []string{labelTitle, labelMetadata, labelText}, nil},
		{domain.KindBinary, []string{labelTitle, labelMetadata, labelFile}, nil},
		{domain.KindCard, []string{labelTitle, labelMetadata, labelCardNumber, labelCardHolder, labelCardExpiry, labelCardCVV, labelCardBank}, []string{labelCardNumber, labelCardCVV}},
		{domain.KindOTP, []string{labelTitle, labelMetadata, labelOTPSecret, labelOTPAlgorithm, labelOTPDigits, labelOTPPeriod, labelOTPCounter}, []string{labelOTPSecret}},
	}
	for _, tc := range cases {
		t.Run(tc.kind.String(), func(t *testing.T) {
			fields := fieldsForKind(tc.kind, nil)
			if len(fields) != len(tc.labels) {
				t.Fatalf("fields = %d, want %d", len(fields), len(tc.labels))
			}
			for i, field := range fields {
				if field.label != tc.labels[i] {
					t.Fatalf("field %d = %q, want %q", i, field.label, tc.labels[i])
				}
				if field.input.Prompt != "" || field.input.CharLimit != 4096 || field.input.Width != 58 {
					t.Fatalf("unexpected input settings for %q", field.label)
				}
				mode := textinput.EchoNormal
				for _, secret := range tc.secret {
					if secret == field.label {
						mode = textinput.EchoPassword
					}
				}
				if field.input.EchoMode != mode {
					t.Fatalf("echo mode for %q = %v, want %v", field.label, field.input.EchoMode, mode)
				}
			}
		})
	}
}

func TestFormBuildEveryKind(t *testing.T) {
	binaryPath := filepath.Join(t.TempDir(), "data.bin")
	if err := os.WriteFile(binaryPath, []byte("stored bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		kind  domain.SecretKind
		edit  bool
		files []byte
		value map[string]string
		check func(*testing.T, domain.Payload)
	}{
		{
			name:  "credential",
			kind:  domain.KindCredential,
			value: map[string]string{labelTitle: "Mail", labelMetadata: "tag", labelLogin: "user", labelPassword: "pass"},
			check: func(t *testing.T, payload domain.Payload) {
				if payload.Metadata != "tag" || payload.Login != "user" || payload.Password != "pass" {
					t.Fatalf("unexpected credential: %+v", payload)
				}
			},
		},
		{
			name:  "text",
			kind:  domain.KindText,
			value: map[string]string{labelTitle: "Note", labelText: "body"},
			check: func(t *testing.T, payload domain.Payload) {
				if payload.Text != "body" {
					t.Fatalf("unexpected text: %q", payload.Text)
				}
			},
		},
		{
			name:  "binary from file",
			kind:  domain.KindBinary,
			value: map[string]string{labelTitle: "Blob", labelFile: binaryPath},
			check: func(t *testing.T, payload domain.Payload) {
				if string(payload.Binary) != "stored bytes" {
					t.Fatalf("unexpected binary: %q", payload.Binary)
				}
			},
		},
		{
			name:  "binary from entry",
			kind:  domain.KindBinary,
			edit:  true,
			files: []byte("original"),
			value: map[string]string{labelTitle: "Blob"},
			check: func(t *testing.T, payload domain.Payload) {
				if string(payload.Binary) != "original" {
					t.Fatalf("unexpected binary: %q", payload.Binary)
				}
			},
		},
		{
			name:  "card",
			kind:  domain.KindCard,
			value: map[string]string{labelTitle: "Card", labelCardNumber: "4111", labelCardHolder: "A B", labelCardExpiry: "12/30", labelCardCVV: "777", labelCardBank: "Bank"},
			check: func(t *testing.T, payload domain.Payload) {
				if payload.Card == nil || payload.Card.Number != "4111" || payload.Card.Holder != "A B" || payload.Card.Expiry != "12/30" || payload.Card.CVV != "777" || payload.Card.BankName != "Bank" {
					t.Fatalf("unexpected card: %+v", payload.Card)
				}
			},
		},
		{
			name:  "otp",
			kind:  domain.KindOTP,
			value: map[string]string{labelTitle: "Token", labelOTPSecret: "JBSWY3DPEHPK3PXP", labelOTPAlgorithm: "SHA512", labelOTPDigits: "8", labelOTPPeriod: "60", labelOTPCounter: "4"},
			check: func(t *testing.T, payload domain.Payload) {
				if payload.OTP == nil || payload.OTP.Algorithm != "SHA512" || payload.OTP.Digits != 8 || payload.OTP.Period != 60 || payload.OTP.Counter != 4 {
					t.Fatalf("unexpected otp: %+v", payload.OTP)
				}
			},
		},
		{
			name:  "otp defaults",
			kind:  domain.KindOTP,
			value: map[string]string{labelTitle: "Token", labelOTPSecret: "JBSWY3DPEHPK3PXP", labelOTPAlgorithm: "SHA1", labelOTPDigits: "6", labelOTPPeriod: "30", labelOTPCounter: "0"},
			check: func(t *testing.T, payload domain.Payload) {
				if payload.OTP == nil || payload.OTP.Algorithm != "SHA1" || payload.OTP.Digits != 6 || payload.OTP.Period != 30 {
					t.Fatalf("unexpected otp defaults: %+v", payload.OTP)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := newFormModel(kindIndexFor(tc.kind), tc.edit, "id", tc.value, tc.files)
			payload, err := form.build()
			if err != nil {
				t.Fatal(err)
			}
			if payload.Kind != tc.kind || payload.Title != tc.value[labelTitle] {
				t.Fatalf("unexpected payload: %+v", payload)
			}
			tc.check(t, payload)
		})
	}
}

func TestFormBuildErrors(t *testing.T) {
	cases := []struct {
		name  string
		kind  domain.SecretKind
		value map[string]string
		want  string
	}{
		{"no title", domain.KindText, map[string]string{labelText: "body"}, "is required"},
		{"no login", domain.KindCredential, map[string]string{labelTitle: "T", labelPassword: "p"}, "Login and Password are required"},
		{"no password", domain.KindCredential, map[string]string{labelTitle: "T", labelLogin: "u"}, "Login and Password are required"},
		{"no text", domain.KindText, map[string]string{labelTitle: "T"}, "Text cannot be empty"},
		{"no file", domain.KindBinary, map[string]string{labelTitle: "T"}, "File is required"},
		{"missing file", domain.KindBinary, map[string]string{labelTitle: "T", labelFile: filepath.Join(t.TempDir(), "missing")}, "no such file"},
		{"card fields", domain.KindCard, map[string]string{labelTitle: "T", labelCardNumber: "4111"}, "Card number, Holder, Expiry and CVV are required"},
		{"no otp secret", domain.KindOTP, map[string]string{labelTitle: "T"}, "Base32 key is required"},
		{"bad otp digits", domain.KindOTP, map[string]string{labelTitle: "T", labelOTPSecret: "JBSWY3DPEHPK3PXP", labelOTPDigits: "x"}, "Digits: enter a number"},
		{"bad otp period", domain.KindOTP, map[string]string{labelTitle: "T", labelOTPSecret: "JBSWY3DPEHPK3PXP", labelOTPDigits: "6", labelOTPPeriod: "x"}, "Period: enter a number"},
		{"bad otp counter", domain.KindOTP, map[string]string{labelTitle: "T", labelOTPSecret: "JBSWY3DPEHPK3PXP", labelOTPDigits: "6", labelOTPPeriod: "30", labelOTPCounter: "x"}, "Counter: enter a number"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := newFormModel(kindIndexFor(tc.kind), false, "", tc.value, nil)
			_, err := form.build()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestFormFromEveryEntryKind(t *testing.T) {
	cases := []struct {
		name    string
		entry   domain.Entry
		want    map[string]string
		binary  string
		kindIdx int
	}{
		{
			name:    "credential",
			entry:   domain.Entry{ID: "1", Payload: domain.Payload{Kind: domain.KindCredential, Title: "T", Metadata: "m", Login: "u", Password: "p"}},
			want:    map[string]string{labelTitle: "T", labelMetadata: "m", labelLogin: "u", labelPassword: "p"},
			kindIdx: 0,
		},
		{
			name:    "text",
			entry:   domain.Entry{ID: "1", Payload: domain.Payload{Kind: domain.KindText, Title: "T", Text: "body"}},
			want:    map[string]string{labelText: "body"},
			kindIdx: 1,
		},
		{
			name:    "binary",
			entry:   domain.Entry{ID: "1", Payload: domain.Payload{Kind: domain.KindBinary, Title: "T", Binary: []byte("bytes")}},
			want:    map[string]string{labelTitle: "T"},
			binary:  "bytes",
			kindIdx: 2,
		},
		{
			name:    "card",
			entry:   domain.Entry{ID: "1", Payload: domain.Payload{Kind: domain.KindCard, Card: &domain.Card{Number: "4111", Holder: "A", Expiry: "12/30", CVV: "777", BankName: "B"}}},
			want:    map[string]string{labelCardNumber: "4111", labelCardHolder: "A", labelCardExpiry: "12/30", labelCardCVV: "777", labelCardBank: "B"},
			kindIdx: 3,
		},
		{
			name:    "card without details",
			entry:   domain.Entry{ID: "1", Payload: domain.Payload{Kind: domain.KindCard}},
			want:    map[string]string{labelCardNumber: ""},
			kindIdx: 3,
		},
		{
			name:    "otp",
			entry:   domain.Entry{ID: "1", Payload: domain.Payload{Kind: domain.KindOTP, OTP: &domain.OTP{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA256", Digits: 8, Period: 0, Counter: 7}}},
			want:    map[string]string{labelOTPSecret: "JBSWY3DPEHPK3PXP", labelOTPAlgorithm: "SHA256", labelOTPDigits: "8", labelOTPPeriod: "0", labelOTPCounter: "7"},
			kindIdx: 4,
		},
		{
			name:    "otp without details",
			entry:   domain.Entry{ID: "1", Payload: domain.Payload{Kind: domain.KindOTP}},
			want:    map[string]string{labelOTPSecret: ""},
			kindIdx: 4,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := newFormFromEntry(tc.entry)
			if !form.editing || form.id != "1" || form.kindIndex != tc.kindIdx {
				t.Fatalf("unexpected form state: %+v", form)
			}
			for label, want := range tc.want {
				if form.values[label] != want {
					t.Fatalf("%s = %q, want %q", label, form.values[label], want)
				}
			}
			if string(form.binary) != tc.binary {
				t.Fatalf("binary = %q, want %q", form.binary, tc.binary)
			}
		})
	}
	if kindIndexFor(domain.SecretKind(99)) != 0 {
		t.Fatal("unknown kind must map to the first form")
	}
}

func TestFormNavigation(t *testing.T) {
	form := newFormModel(kindIndexFor(domain.KindCredential), false, "", map[string]string{labelTitle: "T"}, nil)
	m := &model{client: testClient(t), screen: screenVault, width: 100, height: 30, form: form}

	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if form.focus != 1 {
		t.Fatalf("tab focus = %d", form.focus)
	}
	form.err = "old"
	m.Update(key('!'))
	if form.values[labelTitle] != "T!" || form.err != "" {
		t.Fatalf("typing did not sync values: %q, err %q", form.values[labelTitle], form.err)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if form.focus != 0 {
		t.Fatalf("shift+tab focus = %d", form.focus)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if form.focus != len(form.fields) {
		t.Fatalf("backward wrap focus = %d", form.focus)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if form.focus != 0 {
		t.Fatalf("forward wrap focus = %d", form.focus)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyLeft})
	if form.kindIndex != kindIndexFor(domain.KindOTP) || len(form.fields) != 7 {
		t.Fatalf("left did not switch kind: %d, %d", form.kindIndex, len(form.fields))
	}
	if form.values[labelTitle] != "T!" {
		t.Fatalf("title lost on kind switch: %q", form.values[labelTitle])
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRight})
	if form.kindIndex != kindIndexFor(domain.KindCredential) {
		t.Fatalf("right did not switch back: %d", form.kindIndex)
	}
	m.Update(key('x'))
	if form.values[labelTitle] != "T!" {
		t.Fatalf("kind row accepted a rune: %q", form.values[labelTitle])
	}
	form.focusAt(1)
	m.Update(tea.KeyMsg{Type: tea.KeyLeft})
	if form.kindIndex != kindIndexFor(domain.KindCredential) {
		t.Fatal("left changed kind while a field was focused")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.form != nil {
		t.Fatal("escape did not close the form")
	}
}

func TestFormSubmitErrorsAndTitles(t *testing.T) {
	form := newFormModel(kindIndexFor(domain.KindText), false, "", map[string]string{}, nil)
	m := &model{client: testClient(t), screen: screenVault, width: 100, height: 30, form: form}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || m.form == nil || !strings.Contains(m.form.err, "is required") {
		t.Fatalf("invalid form was submitted: cmd = %v, err = %q", cmd, m.form.err)
	}
	if view := m.View(); !strings.Contains(view, "Add entry") || !strings.Contains(view, "! "+m.form.err) {
		t.Fatalf("form error is not rendered: %s", view)
	}
	if formTitle(&formModel{editing: true}) != "Edit entry" {
		t.Fatal("unexpected editing title")
	}
}

func TestAuthInputAndValidation(t *testing.T) {
	m := newModel(testClient(t))
	m.width = 120
	m.height = 36
	m.Update(key('a'))
	if m.auth.login.Value() != "a" {
		t.Fatalf("login = %q", m.auth.login.Value())
	}
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if m.auth.focus != 1 {
		t.Fatalf("auth focus = %d", m.auth.focus)
	}
	m.Update(key('b'))
	if m.auth.password.Value() != "b" {
		t.Fatalf("password = %q", m.auth.password.Value())
	}
	m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.auth.focus != 0 {
		t.Fatalf("auth focus after shift+tab = %d", m.auth.focus)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	if m.auth.register || !strings.Contains(m.notice, "open") {
		t.Fatalf("login mode = %v, notice = %q", m.auth.register, m.notice)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	if !m.auth.register || !strings.Contains(m.notice, "create") {
		t.Fatalf("register mode = %v, notice = %q", m.auth.register, m.notice)
	}
	assertQuit(t, func() tea.Cmd { _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc}); return cmd }())

	missingLogin := newModel(testClient(t))
	missingLogin.auth.password.SetValue("secret")
	_, cmd := missingLogin.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if missingLogin.err == "" || missingLogin.auth.focus != 0 || cmd == nil {
		t.Fatalf("missing login was accepted: err %q, focus %d", missingLogin.err, missingLogin.auth.focus)
	}
	missingPassword := newModel(testClient(t))
	missingPassword.auth.login.SetValue("user")
	_, cmd = missingPassword.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if missingPassword.err == "" || cmd != nil {
		t.Fatalf("missing password was accepted: err %q, cmd %v", missingPassword.err, cmd)
	}
}

func TestAuthSubmitFailureWithoutNetwork(t *testing.T) {
	m := newModel(unlockedClient(t))
	m.width = 120
	m.height = 36
	m.auth.login.SetValue("user")
	m.auth.password.SetValue("vault-password")
	m.auth.register = true
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	msg := runDone(t, cmd)
	if msg.action != actionAuth || msg.err == nil || !strings.Contains(msg.err.Error(), "a local vault already exists") {
		t.Fatalf("unexpected auth result: %+v", msg)
	}
	updated, ok := next.(*model)
	if !ok {
		t.Fatal("unexpected model type")
	}
	updated.applyDone(msg)
	if updated.err != msg.err.Error() || updated.notice != "Operation failed" {
		t.Fatalf("error state = %q, %q", updated.err, updated.notice)
	}
	if view := updated.View(); !strings.Contains(view, "! "+msg.err.Error()) {
		t.Fatalf("auth error is not rendered: %s", view)
	}
}

func TestApplyDoneBranches(t *testing.T) {
	client := unlockedClient(t)
	entry, err := client.Put(context.Background(), domain.Payload{Kind: domain.KindText, Title: "T", Text: "body"})
	if err != nil {
		t.Fatal(err)
	}
	m := vaultModel(t, client)
	m.screen = screenVault
	m.otpCode = "111111"
	m.applyDone(doneMsg{action: actionOTP, value: "654321"})
	if m.otpCode != "654321" {
		t.Fatalf("otp code = %q", m.otpCode)
	}
	m.auth.password.SetValue("secret")
	m.applyDone(doneMsg{action: actionLogout, success: "bye"})
	if m.screen != screenAuth || m.entries != nil || m.otpCode != "" || m.auth.password.Value() != "" {
		t.Fatalf("logout state = %+v", m)
	}
	m.applyDone(doneMsg{err: errors.New("boom")})
	if m.err != "boom" || m.notice != "Operation failed" {
		t.Fatalf("error state = %q, %q", m.err, m.notice)
	}
	for _, action := range []string{actionAuth, actionSync, actionAdd, actionUpdate, actionDelete} {
		m.entries = nil
		m.applyDone(doneMsg{action: action, success: "ok"})
		if len(m.entries) != 1 || m.entries[0].ID != entry.ID {
			t.Fatalf("%s did not refresh entries: %+v", action, m.entries)
		}
	}
}

func TestVaultNavigation(t *testing.T) {
	m := vaultModel(t, testClient(t))
	m.entries = []domain.Entry{
		{ID: "1", Payload: domain.Payload{Kind: domain.KindText, Title: "First"}},
		{ID: "2", Payload: domain.Payload{Kind: domain.KindText, Title: "Second"}},
		{ID: "3", Payload: domain.Payload{Kind: domain.KindText, Title: "Third"}},
	}
	m.Update(key('j'))
	if m.cursor != 1 {
		t.Fatalf("cursor after j = %d", m.cursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.cursor != 2 {
		t.Fatalf("cursor after down = %d", m.cursor)
	}
	m.Update(key('j'))
	if m.cursor != 2 {
		t.Fatalf("cursor was not clamped: %d", m.cursor)
	}
	m.Update(key('g'))
	if m.cursor != 0 {
		t.Fatalf("cursor after g = %d", m.cursor)
	}
	m.Update(key('G'))
	if m.cursor != 2 {
		t.Fatalf("cursor after G = %d", m.cursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.cursor != 1 {
		t.Fatalf("cursor after up = %d", m.cursor)
	}
	m.Update(key('k'))
	if m.cursor != 0 {
		t.Fatalf("cursor after k = %d", m.cursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.cursor != 0 {
		t.Fatalf("cursor was not clamped: %d", m.cursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeySpace})
	if !m.reveal {
		t.Fatal("space did not reveal secrets")
	}
	m.Update(tea.KeyMsg{Type: tea.KeySpace})
	if m.reveal {
		t.Fatal("space did not hide secrets")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if m.focus != focusDetail {
		t.Fatalf("focus = %d", m.focus)
	}
	m.Update(key('j'))
	if m.detailOffset != 1 {
		t.Fatalf("detail offset = %d", m.detailOffset)
	}
	m.Update(key('k'))
	if m.detailOffset != 0 {
		t.Fatalf("detail offset after k = %d", m.detailOffset)
	}
	m.Update(key('k'))
	if m.detailOffset != 0 {
		t.Fatalf("detail offset was not clamped: %d", m.detailOffset)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if m.focus != focusList {
		t.Fatalf("focus = %d", m.focus)
	}
	assertQuit(t, func() tea.Cmd { _, cmd := m.Update(key('q')); return cmd }())
	m.busy = true
	cursor := m.cursor
	m.Update(key('j'))
	if m.cursor != cursor {
		t.Fatal("busy model accepted navigation")
	}
	assertQuit(t, func() tea.Cmd { _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC}); return cmd }())
}

func TestSelectionHelpers(t *testing.T) {
	m := vaultModel(t, testClient(t))
	if _, ok := m.selected(); ok {
		t.Fatal("empty selection must fail")
	}
	m.selectAt(5)
	if m.cursor != 0 {
		t.Fatalf("cursor = %d", m.cursor)
	}
	m.entries = []domain.Entry{{ID: "1", Payload: domain.Payload{Kind: domain.KindText, Title: "T"}}}
	m.reveal = true
	m.detailOffset = 3
	m.otpCode = "123456"
	m.otpID = "1"
	m.selectAt(-1)
	if m.cursor != 0 || m.reveal || m.detailOffset != 0 || m.otpCode != "" || m.otpID != "" {
		t.Fatalf("selection state was not reset: %+v", m)
	}
	m.selectAt(9)
	if m.cursor != 0 {
		t.Fatalf("cursor after large index = %d", m.cursor)
	}
	m.cursor = -1
	if _, ok := m.selected(); ok {
		t.Fatal("negative cursor must fail")
	}
	m.cursor = 1
	if _, ok := m.selected(); ok {
		t.Fatal("out of range cursor must fail")
	}
	m.cursor = 0
	if entry, ok := m.selected(); !ok || entry.ID != "1" {
		t.Fatalf("unexpected selection: %+v, %v", entry, ok)
	}
	m.cursor = 5
	m.refresh()
	if m.cursor != 0 || len(m.entries) != 0 {
		t.Fatalf("refresh did not clamp cursor: %d, %d", m.cursor, len(m.entries))
	}
}

func TestVaultActionsWithoutSelection(t *testing.T) {
	m := vaultModel(t, testClient(t))
	for _, k := range []rune{'e', 'd', 'o'} {
		_, cmd := m.Update(key(k))
		if cmd != nil || !strings.Contains(m.notice, "Select an entry first") {
			t.Fatalf("%c did not report a missing selection: %q", k, m.notice)
		}
	}
	m.entries = []domain.Entry{{ID: "1", Payload: domain.Payload{Kind: domain.KindText, Title: "T"}}}
	_, cmd := m.Update(key('o'))
	if cmd != nil || !strings.Contains(m.notice, "has no OTP") {
		t.Fatalf("otp on text entry: %q", m.notice)
	}
	m.Update(key('e'))
	if m.form == nil || !m.form.editing || m.form.id != "1" {
		t.Fatalf("e did not open an edit form: %+v", m.form)
	}
	m.form = nil
	_, cmd = m.Update(key('d'))
	if cmd != nil || m.confirm == nil || m.confirm.id != "1" || m.confirm.title != "T" {
		t.Fatalf("d did not open confirmation: %+v", m.confirm)
	}
	m.confirm = nil
	m.Update(key('a'))
	if m.form == nil || m.form.editing {
		t.Fatal("a did not open a new form")
	}
}

func TestSyncAndLogoutCommands(t *testing.T) {
	m := vaultModel(t, testClient(t))
	_, cmd := m.Update(key('s'))
	if !m.busy || m.notice != "syncing..." {
		t.Fatalf("sync did not start: busy %v, notice %q", m.busy, m.notice)
	}
	msg := runDone(t, cmd)
	if msg.action != actionSync || msg.err == nil {
		t.Fatalf("unexpected sync result: %+v", msg)
	}
	m.applyDone(msg)
	if m.busy {
		t.Fatal("sync did not finish")
	}
	_, cmd = m.Update(key('l'))
	msg = runDone(t, cmd)
	if msg.action != actionLogout || msg.err == nil || !strings.Contains(msg.err.Error(), "locked") {
		t.Fatalf("unexpected logout result: %+v", msg)
	}
	m.applyDone(msg)
}

func TestConfirmKeysAndView(t *testing.T) {
	client := unlockedClient(t)
	entry, err := client.Put(context.Background(), domain.Payload{Kind: domain.KindText, Title: "T", Text: "body"})
	if err != nil {
		t.Fatal(err)
	}
	m := vaultModel(t, client)
	m.confirm = &confirmModel{id: entry.ID, title: entry.Payload.Title}
	if view := m.View(); !strings.Contains(view, "Delete entry") || !strings.Contains(view, `Delete "T"?`) {
		t.Fatalf("confirm view = %s", view)
	}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd != nil || m.confirm != nil {
		t.Fatal("escape did not cancel deletion")
	}
	m.confirm = &confirmModel{id: entry.ID, title: entry.Payload.Title}
	_, cmd = m.Update(key('n'))
	if cmd != nil || m.confirm != nil {
		t.Fatal("n did not cancel deletion")
	}
	m.confirm = &confirmModel{id: entry.ID, title: entry.Payload.Title}
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	msg := runDone(t, cmd)
	if msg.action != actionDelete || msg.err != nil || m.confirm != nil {
		t.Fatalf("unexpected delete result: %+v", msg)
	}
	m.applyDone(msg)
	if len(m.entries) != 0 {
		t.Fatalf("entries after delete = %+v", m.entries)
	}
}

func TestFormSubmitUpdate(t *testing.T) {
	client := unlockedClient(t)
	entry, err := client.Put(context.Background(), domain.Payload{Kind: domain.KindText, Title: "Old", Text: "body"})
	if err != nil {
		t.Fatal(err)
	}
	m := vaultModel(t, client)
	m.Update(key('e'))
	if m.form == nil {
		t.Fatal("e did not open the edit form")
	}
	m.form.fields[0].input.SetValue("New")
	m.form.syncValues()
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	msg := runDone(t, cmd)
	if msg.action != actionUpdate || msg.err != nil || msg.success != "Entry updated" {
		t.Fatalf("unexpected update result: %+v", msg)
	}
	m.applyDone(msg)
	if len(m.entries) != 1 || m.entries[0].ID != entry.ID || m.entries[0].Payload.Title != "New" {
		t.Fatalf("entries after update = %+v", m.entries)
	}
}

func TestAuthViewRendering(t *testing.T) {
	m := newModel(testClient(t))
	m.width = 0
	m.height = 0
	view := m.View()
	for _, want := range []string{"gophkeeper", "New vault", "Login", "Password", "login", "vault password", "Tab field", "Enter vault credentials"} {
		if !strings.Contains(view, want) {
			t.Fatalf("auth view missing %q: %s", want, view)
		}
	}
	m.width = 100
	m.height = 30
	if view = m.View(); !strings.Contains(view, "gophkeeper") {
		t.Fatalf("placed auth view = %s", view)
	}
	m.err = "problem"
	if view = m.View(); !strings.Contains(view, "! problem") || strings.Contains(view, "Enter vault credentials") {
		t.Fatalf("auth error view = %s", view)
	}
	m.err = ""
	m.notice = "ready"
	if view = m.View(); !strings.Contains(view, "ready") {
		t.Fatalf("auth notice view = %s", view)
	}
	m.auth.register = false
	if view = m.View(); !strings.Contains(view, "Existing vault") {
		t.Fatalf("login view = %s", view)
	}
	if row := authRow("Login", m.auth.login, true); !strings.Contains(row, "> ") {
		t.Fatalf("focused row = %q", row)
	}
	empty := textinput.New()
	empty.Prompt = ""
	empty.Placeholder = "login"
	if row := authRow("Login", empty, false); !strings.HasPrefix(row, "  ") || !strings.Contains(row, "login") {
		t.Fatalf("unfocused row = %q", row)
	}
}

func TestDashboardWideAndNarrowRendering(t *testing.T) {
	longTitle := strings.Repeat("D", 60)
	m := vaultModel(t, testClient(t))
	m.notice = "ready"
	m.entries = []domain.Entry{{ID: "1", Payload: domain.Payload{Kind: domain.KindText, Title: longTitle}}}
	if view := m.View(); !strings.Contains(view, "Entries") || !strings.Contains(view, "Details") || !strings.Contains(view, "Status") || !strings.Contains(view, "Keys") || !strings.Contains(view, "ready") {
		t.Fatalf("wide dashboard = %s", view)
	}
	if list := m.listView(); !strings.Contains(list, "...") || strings.Contains(list, longTitle) {
		t.Fatalf("long title was not clipped: %s", list)
	}
	m.width = 60
	m.height = 20
	if view := m.View(); !strings.Contains(view, "Entries") || !strings.Contains(view, "Details") {
		t.Fatalf("narrow dashboard = %s", view)
	}
	m.width = 120
	m.height = 36
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if view := m.View(); !strings.Contains(view, "details") {
		t.Fatalf("focus is not rendered: %s", view)
	}
	m.err = "bad"
	if view := m.View(); !strings.Contains(view, "s retry") {
		t.Fatalf("error footer = %s", view)
	}
	m.busy = true
	m.notice = "working"
	if view := m.footerView(); !strings.Contains(view, "working") || strings.Contains(view, "s retry") {
		t.Fatalf("busy footer = %q", view)
	}
}

func TestDashboardFitsTerminal(t *testing.T) {
	cases := []struct {
		name   string
		width  int
		height int
		side   bool
	}{
		{name: "wide", width: 144, height: 48, side: true},
		{name: "short wide", width: 144, height: 20, side: true},
		{name: "minimum wide", width: 118, height: 30, side: true},
		{name: "just below wide", width: 117, height: 30, side: false},
		{name: "wide compact side", width: 160, height: 18, side: true},
		{name: "wide without side", width: 160, height: 16, side: false},
		{name: "stacked", width: 80, height: 24, side: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := vaultModel(t, testClient(t))
			m.width = tc.width
			m.height = tc.height
			m.notice = "ready"
			m.entries = []domain.Entry{{
				ID:        "1",
				UpdatedAt: time.Date(2026, 12, 10, 10, 20, 0, 0, time.UTC),
				Payload: domain.Payload{
					Kind:     domain.KindCredential,
					Title:    "CARD " + strings.Repeat("D", 60),
					Login:    "user",
					Password: "secret",
				},
			}}
			view := m.View()
			lines := strings.Split(view, "\n")
			if len(lines) != tc.height {
				t.Fatalf("view height = %d, want %d", len(lines), tc.height)
			}
			for i, line := range lines {
				if width := lipgloss.Width(line); width > tc.width {
					t.Fatalf("line %d width = %d, want <= %d: %q", i, width, tc.width, line)
				}
			}
			if !strings.Contains(view, "gophkeeper") || !strings.Contains(view, "ready") {
				t.Fatalf("header or footer missing: %s", view)
			}
			if hasSide := strings.Contains(view, "Focus:"); hasSide != tc.side {
				t.Fatalf("side pane visible = %v, want %v: %s", hasSide, tc.side, view)
			}
			found := false
			for _, line := range strings.Split(m.listView(), "\n") {
				if strings.Contains(line, "12-10 10:20") {
					if !strings.Contains(line, "CARD") {
						t.Fatalf("entry row is split: %q", line)
					}
					found = true
				}
			}
			if !found {
				t.Fatalf("entry row with title and date not found: %q", m.listView())
			}
		})
	}
}

func TestDetailViewsForEveryKind(t *testing.T) {
	cases := []struct {
		name    string
		payload domain.Payload
		reveal  bool
		otpID   string
		otpCode string
		want    []string
		avoid   []string
	}{
		{
			name:    "credential masked",
			payload: domain.Payload{Kind: domain.KindCredential, Title: "T", Metadata: "tag", Login: "user", Password: "hidden"},
			want:    []string{"credential", "T", "tag", "user", "********"},
			avoid:   []string{"hidden"},
		},
		{
			name:    "credential revealed",
			payload: domain.Payload{Kind: domain.KindCredential, Login: "user", Password: "hidden"},
			reveal:  true,
			want:    []string{"hidden"},
		},
		{
			name:    "text",
			payload: domain.Payload{Kind: domain.KindText, Text: "note body"},
			want:    []string{"note body"},
		},
		{
			name:    "binary",
			payload: domain.Payload{Kind: domain.KindBinary, Binary: []byte("123456789012")},
			want:    []string{"Size", "12 bytes", "get command"},
		},
		{
			name:    "card masked",
			payload: domain.Payload{Kind: domain.KindCard, Card: &domain.Card{Number: "4111111111111111", Holder: "A B", Expiry: "12/30", CVV: "777", BankName: "Bank"}},
			want:    []string{"**** **** **** 1111", "A B", "12/30", "Bank", "********"},
			avoid:   []string{"777", "4111111111111111"},
		},
		{
			name:    "card revealed",
			payload: domain.Payload{Kind: domain.KindCard, Card: &domain.Card{Number: "4111111111111111", CVV: "777"}},
			reveal:  true,
			want:    []string{"4111111111111111", "777"},
		},
		{
			name:    "totp with code",
			payload: domain.Payload{Kind: domain.KindOTP, OTP: &domain.OTP{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}},
			otpID:   "1",
			otpCode: "123456",
			want:    []string{"SHA1", "Digits", "Period", "30 s", "Code", "123456"},
			avoid:   []string{"JBSWY3DPEHPK3PXP"},
		},
		{
			name:    "hotp",
			payload: domain.Payload{Kind: domain.KindOTP, OTP: &domain.OTP{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA256", Digits: 8, Counter: 5}},
			otpID:   "other",
			otpCode: "123456",
			want:    []string{"SHA256", "8", "Counter", "5"},
			avoid:   []string{"Code", "123456"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := vaultModel(t, testClient(t))
			m.entries = []domain.Entry{{ID: "1", Payload: tc.payload}}
			m.reveal = tc.reveal
			m.otpID = tc.otpID
			m.otpCode = tc.otpCode
			view := m.detailView()
			for _, want := range tc.want {
				if !strings.Contains(view, want) {
					t.Fatalf("detail view missing %q: %s", want, view)
				}
			}
			for _, avoid := range tc.avoid {
				if strings.Contains(view, avoid) {
					t.Fatalf("detail view shows %q: %s", avoid, view)
				}
			}
		})
	}
}

func TestDetailAndConfirmFallbackViews(t *testing.T) {
	m := vaultModel(t, testClient(t))
	if view := m.detailView(); !strings.Contains(view, "No entry selected") || !strings.Contains(view, "j/k selects an entry") {
		t.Fatalf("empty detail view = %s", view)
	}
	m.confirm = &confirmModel{id: "1", title: "T"}
	if view := m.confirmView(); !strings.Contains(view, "y confirm") || !strings.Contains(view, "n cancel") {
		t.Fatalf("confirm view = %s", view)
	}
}

func TestFormViewRendering(t *testing.T) {
	form := newFormModel(kindIndexFor(domain.KindCard), false, "", map[string]string{labelTitle: "T"}, nil)
	form.focusAt(2)
	m := &model{client: testClient(t), screen: screenVault, width: 100, height: 30, form: form}
	view := m.formView()
	for _, want := range []string{"Add entry", "left/right", "card", "Card number", "Holder", "CVV", "Tab field"} {
		if !strings.Contains(view, want) {
			t.Fatalf("form view missing %q: %s", want, view)
		}
	}
	form.err = "error"
	if view = m.formView(); !strings.Contains(view, "! error") {
		t.Fatalf("form error view = %s", view)
	}
	form.editing = true
	if view = m.formView(); !strings.Contains(view, "Edit entry") {
		t.Fatalf("editing form view = %s", view)
	}
	form.focusAt(0)
	if view = m.formView(); !strings.Contains(view, "> ") {
		t.Fatalf("kind focus is not rendered: %s", view)
	}
}

func TestLayoutHelpers(t *testing.T) {
	if maskCard("12") != "****" {
		t.Fatal("short card was not masked")
	}
	if maskCard("4111111111111111") != "**** **** **** 1111" {
		t.Fatal("card mask is wrong")
	}
	if maxInt(3, 5) != 5 || maxInt(5, 3) != 5 {
		t.Fatal("maxInt is wrong")
	}
	if clipRunes("abcdef", 0) != "" || clipRunes("abcdef", 2) != "ab" || clipRunes("abcdef", 3) != "abc" || clipRunes("abcdef", 5) != "ab..." || clipRunes("abcdef", 10) != "abcdef" {
		t.Fatal("clipRunes is wrong")
	}
	if clipRunes("Hello", 4) != "H..." {
		t.Fatal("runes were not clipped")
	}
	if fitLines("aaa\nbbbb\ncccc", 4, 2) != "aaa\nbbbb" {
		t.Fatal("fitLines is wrong")
	}
	if overlay("base", "modal", 0, 0) != "modal" {
		t.Fatal("overlay with no size must return the modal")
	}
	if view := overlay("base", "modal", 20, 10); !strings.Contains(view, "modal") {
		t.Fatalf("placed overlay = %s", view)
	}
	if line := fieldLine("A", "b"); !strings.HasPrefix(line, "A:") || !strings.HasSuffix(line, "b") {
		t.Fatalf("field line = %q", line)
	}
}
