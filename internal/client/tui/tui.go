// Package tui implements the Bubble Tea terminal interface for the client.
package tui

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/voidrunr/gophkeeper/internal/client/core"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

const (
	screenAuth = iota
	screenVault

	focusList = iota
	focusDetail

	actionAuth   = "auth"
	actionAdd    = "add"
	actionUpdate = "update"
	actionDelete = "delete"
	actionSync   = "sync"
	actionOTP    = "otp"
	actionLogout = "logout"

	labelTitle        = "Title"
	labelMetadata     = "Metadata"
	labelLogin        = "Login"
	labelPassword     = "Password"
	labelText         = "Text"
	labelFile         = "File"
	labelCardNumber   = "Card number"
	labelCardHolder   = "Holder"
	labelCardExpiry   = "Expiry"
	labelCardCVV      = "CVV"
	labelCardBank     = "Bank"
	labelOTPSecret    = "Base32 key"
	labelOTPAlgorithm = "Algorithm"
	labelOTPDigits    = "Digits"
	labelOTPPeriod    = "Period"
	labelOTPCounter   = "Counter"

	panePaddingWidth      = 2
	paneFrameWidth        = panePaddingWidth + 2
	sidePaneWidth         = 22
	minListPaneWidth      = 50
	minDetailPaneWidth    = 34
	minSidePaneHeight     = 14
	minWideDashboardWidth = minListPaneWidth + minDetailPaneWidth + sidePaneWidth + 3*paneFrameWidth
)

var (
	textColor   = lipgloss.AdaptiveColor{Light: "#1F2328", Dark: "#E6EDF3"}
	mutedColor  = lipgloss.AdaptiveColor{Light: "#59636E", Dark: "#8B949E"}
	accentColor = lipgloss.AdaptiveColor{Light: "#9A6700", Dark: "#FFB454"}

	appStyle  = lipgloss.NewStyle().Foreground(textColor)
	paneStyle = lipgloss.NewStyle().
			Border(lipgloss.NormalBorder()).
			BorderForeground(mutedColor).
			Padding(0, 1)
	activePaneStyle = paneStyle.BorderForeground(accentColor)
	titleStyle      = lipgloss.NewStyle().Foreground(textColor).Bold(true)
	mutedStyle      = lipgloss.NewStyle().Foreground(mutedColor)
	accentStyle     = lipgloss.NewStyle().Foreground(accentColor).Bold(true)
	headerStyle     = lipgloss.NewStyle().Foreground(textColor).Bold(true)
	rowStyle        = lipgloss.NewStyle().Foreground(textColor)
	modalStyle      = lipgloss.NewStyle().
			Border(lipgloss.NormalBorder()).
			BorderForeground(accentColor).
			Foreground(textColor).
			Padding(0, 1)
	kinds = []domain.SecretKind{
		domain.KindCredential,
		domain.KindText,
		domain.KindBinary,
		domain.KindCard,
		domain.KindOTP,
	}
)

type doneMsg struct {
	action  string
	err     error
	success string
	value   string
}

type authModel struct {
	login    textinput.Model
	password textinput.Model
	register bool
	focus    int
}

type formField struct {
	label string
	input textinput.Model
}

type formModel struct {
	kindIndex int
	editing   bool
	id        string
	fields    []formField
	values    map[string]string
	binary    []byte
	focus     int
	err       string
}

type confirmModel struct {
	id    string
	title string
}

type model struct {
	client         *core.Core
	screen         int
	width          int
	height         int
	auth           authModel
	entries        []domain.Entry
	cursor         int
	focus          int
	reveal         bool
	detailOffset   int
	otpID          string
	otpCode        string
	form           *formModel
	confirm        *confirmModel
	busy           bool
	notice         string
	err            string
	writeClipboard func(string) error
}

// Run starts the dashboard on the already constructed client.
func Run(client *core.Core) error {
	m := newModel(client)
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

func newModel(client *core.Core) *model {
	needsSetup := client.NeedsSetup()
	m := &model{
		client:         client,
		screen:         screenAuth,
		auth:           newAuthModel(needsSetup),
		focus:          focusList,
		notice:         "Enter vault credentials",
		writeClipboard: clipboard.WriteAll,
	}
	m.auth.focusAt(m.auth.focus)
	return m
}

func newAuthModel(register bool) authModel {
	login := textinput.New()
	login.Prompt = ""
	login.Placeholder = "login"
	login.CharLimit = 256
	login.Width = 44
	password := textinput.New()
	password.Prompt = ""
	password.Placeholder = "vault password"
	password.EchoMode = textinput.EchoPassword
	password.EchoCharacter = '*'
	password.CharLimit = 256
	password.Width = 44
	focus := 0
	if !register {
		focus = 1
	}
	return authModel{login: login, password: password, register: register, focus: focus}
}

func (a *authModel) focusAt(index int) tea.Cmd {
	a.login.Blur()
	a.password.Blur()
	a.focus = index
	if index == 0 {
		return a.login.Focus()
	}
	return a.password.Focus()
}

// Init implements tea.Model.
func (m *model) Init() tea.Cmd {
	return nil
}

// Update implements tea.Model.
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil
	case doneMsg:
		m.applyDone(msg)
		return m, nil
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			if m.screen == screenVault && m.form == nil && m.confirm == nil && !m.busy {
				m.copySelectedSecret()
				return m, nil
			}
			return m, tea.Quit
		}
		if m.busy {
			return m, nil
		}
		if m.form != nil {
			return m.updateForm(msg)
		}
		if m.confirm != nil {
			return m.updateConfirm(msg)
		}
		if m.screen == screenAuth {
			return m.updateAuth(msg)
		}
		return m.updateVault(msg)
	}
	return m, nil
}

func (m *model) updateAuth(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		return m, tea.Quit
	case "tab", "shift+tab":
		next := 0
		if m.auth.focus == 0 {
			next = 1
		}
		return m, m.auth.focusAt(next)
	case "ctrl+r":
		m.auth.register = !m.auth.register
		m.err = ""
		if m.auth.register {
			m.notice = "Press Enter to create a vault"
		} else {
			m.notice = "Press Enter to open the vault"
		}
		return m, nil
	case "enter":
		return m.submitAuth()
	}
	if m.auth.focus == 0 {
		updated, cmd := m.auth.login.Update(msg)
		m.auth.login = updated
		return m, cmd
	}
	updated, cmd := m.auth.password.Update(msg)
	m.auth.password = updated
	return m, cmd
}

func (m *model) submitAuth() (tea.Model, tea.Cmd) {
	login := strings.TrimSpace(m.auth.login.Value())
	password := m.auth.password.Value()
	if password == "" {
		m.err = "Enter the vault password"
		return m, nil
	}
	if m.auth.register && login == "" {
		m.err = "Enter your login"
		return m, m.auth.focusAt(0)
	}
	register := m.auth.register
	mode := "opening"
	success := "Vault opened"
	if register {
		mode = "registering"
		success = "Vault created"
	}
	cmd := m.start(actionAuth, mode+"...", success, func(ctx context.Context) error {
		if err := m.client.Open(password); err != nil {
			return err
		}
		if register {
			return m.client.Register(ctx, login, password)
		}
		return m.client.Login(ctx, login, password)
	})
	return m, cmd
}

func (m *model) updateVault(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q":
		return m, tea.Quit
	case "tab", "shift+tab":
		if m.focus == focusList {
			m.focus = focusDetail
		} else {
			m.focus = focusList
		}
		return m, nil
	case "up", "k":
		if m.focus == focusDetail {
			if m.detailOffset > 0 {
				m.detailOffset--
			}
			return m, nil
		}
		m.selectAt(m.cursor - 1)
		return m, nil
	case "down", "j":
		if m.focus == focusDetail {
			m.detailOffset++
			return m, nil
		}
		m.selectAt(m.cursor + 1)
		return m, nil
	case "g":
		m.selectAt(0)
		return m, nil
	case "G":
		m.selectAt(len(m.entries) - 1)
		return m, nil
	case " ":
		m.reveal = !m.reveal
		return m, nil
	case "a":
		m.form = newFormModel(0, false, "", nil, nil)
		return m, m.form.focusAt(1)
	case "e":
		entry, ok := m.selected()
		if !ok {
			m.notice = "Select an entry first"
			return m, nil
		}
		m.form = newFormFromEntry(entry)
		return m, m.form.focusAt(1)
	case "d":
		entry, ok := m.selected()
		if !ok {
			m.notice = "Select an entry first"
			return m, nil
		}
		m.confirm = &confirmModel{id: entry.ID, title: entry.Payload.Title}
		return m, nil
	case "o":
		entry, ok := m.selected()
		if !ok {
			m.notice = "Select an entry first"
			return m, nil
		}
		if entry.Payload.Kind != domain.KindOTP {
			m.notice = "Selected entry has no OTP"
			return m, nil
		}
		id := entry.ID
		m.otpID = id
		m.otpCode = ""
		cmd := m.startValue(actionOTP, "generating code...", "Code generated", func(context.Context) (string, error) {
			return m.client.OTP(id)
		})
		return m, cmd
	case "s":
		cmd := m.start(actionSync, "syncing...", "Sync complete", func(ctx context.Context) error {
			return m.client.Sync(ctx)
		})
		return m, cmd
	case "l":
		cmd := m.start(actionLogout, "signing out...", "Signed out", func(ctx context.Context) error {
			return m.client.Logout(ctx)
		})
		return m, cmd
	}
	return m, nil
}

func (m *model) updateForm(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.form = nil
		return m, nil
	case "tab", "shift+tab":
		step := 1
		if msg.String() == "shift+tab" {
			step = -1
		}
		next := m.form.focus + step
		if next < 0 {
			next = len(m.form.fields)
		}
		if next > len(m.form.fields) {
			next = 0
		}
		return m, m.form.focusAt(next)
	case "left", "right":
		if m.form.focus == 0 {
			step := -1
			if msg.String() == "right" {
				step = 1
			}
			next := (m.form.kindIndex + step + len(kinds)) % len(kinds)
			m.form.setKind(next)
			return m, nil
		}
	case "enter":
		return m.submitForm()
	}
	if m.form.focus > 0 {
		index := m.form.focus - 1
		updated, cmd := m.form.fields[index].input.Update(msg)
		m.form.fields[index].input = updated
		m.form.syncValues()
		m.form.err = ""
		return m, cmd
	}
	return m, nil
}

func (m *model) submitForm() (tea.Model, tea.Cmd) {
	payload, err := m.form.build()
	if err != nil {
		m.form.err = err.Error()
		return m, nil
	}
	editing := m.form.editing
	id := m.form.id
	m.form = nil
	if editing {
		cmd := m.start(actionUpdate, "saving...", "Entry updated", func(ctx context.Context) error {
			_, err := m.client.Update(ctx, id, payload)
			return err
		})
		return m, cmd
	}
	cmd := m.start(actionAdd, "saving...", "Entry added", func(ctx context.Context) error {
		_, err := m.client.Put(ctx, payload)
		return err
	})
	return m, cmd
}

func (m *model) updateConfirm(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "n":
		m.confirm = nil
		return m, nil
	case "y", "enter":
		id := m.confirm.id
		m.confirm = nil
		cmd := m.start(actionDelete, "deleting...", "Entry deleted", func(ctx context.Context) error {
			return m.client.Delete(ctx, id)
		})
		return m, cmd
	}
	return m, nil
}

func (m *model) start(action, label, success string, fn func(context.Context) error) tea.Cmd {
	return m.startValue(action, label, success, func(ctx context.Context) (string, error) {
		return "", fn(ctx)
	})
}

func (m *model) startValue(action, label, success string, fn func(context.Context) (string, error)) tea.Cmd {
	m.busy = true
	m.err = ""
	m.notice = label
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	return func() tea.Msg {
		defer cancel()
		value, err := fn(ctx)
		return doneMsg{action: action, err: err, success: success, value: value}
	}
}

func (m *model) applyDone(msg doneMsg) {
	m.busy = false
	if msg.err != nil {
		m.err = msg.err.Error()
		m.notice = "Operation failed"
		return
	}
	m.err = ""
	m.notice = msg.success
	switch msg.action {
	case actionAuth:
		m.screen = screenVault
		m.auth.password.SetValue("")
		m.refresh()
	case actionLogout:
		m.screen = screenAuth
		m.auth.password.SetValue("")
		m.entries = nil
		m.otpCode = ""
	case actionDelete:
		m.refresh()
	case actionSync, actionAdd, actionUpdate:
		m.refresh()
	case actionOTP:
		m.otpCode = msg.value
	}
}

func (m *model) selectAt(index int) {
	if len(m.entries) == 0 {
		m.cursor = 0
		return
	}
	if index < 0 {
		index = 0
	}
	if index >= len(m.entries) {
		index = len(m.entries) - 1
	}
	m.cursor = index
	m.reveal = false
	m.detailOffset = 0
	m.otpCode = ""
	m.otpID = ""
}

func (m *model) refresh() {
	m.entries = m.client.List()
	if m.cursor >= len(m.entries) {
		m.cursor = maxInt(len(m.entries)-1, 0)
	}
	m.reveal = false
	m.detailOffset = 0
	m.otpCode = ""
	m.otpID = ""
}

func (m *model) selected() (domain.Entry, bool) {
	if len(m.entries) == 0 || m.cursor < 0 || m.cursor >= len(m.entries) {
		return domain.Entry{}, false
	}
	return m.entries[m.cursor], true
}

func newField(label, value, placeholder string, secret bool) formField {
	input := textinput.New()
	input.Prompt = ""
	input.Placeholder = placeholder
	input.CharLimit = 4096
	input.Width = 58
	if secret {
		input.EchoMode = textinput.EchoPassword
		input.EchoCharacter = '*'
	}
	input.SetValue(value)
	return formField{label: label, input: input}
}

func fieldsForKind(kind domain.SecretKind, values map[string]string) []formField {
	title := values[labelTitle]
	metadata := values[labelMetadata]
	common := []formField{
		newField(labelTitle, title, "e.g. Email", false),
		newField(labelMetadata, metadata, "optional", false),
	}
	switch kind {
	case domain.KindCredential:
		return append(common,
			newField(labelLogin, values[labelLogin], "login", false),
			newField(labelPassword, values[labelPassword], "password", true),
		)
	case domain.KindText:
		return append(common, newField(labelText, values[labelText], "note", false))
	case domain.KindBinary:
		return append(common, newField(labelFile, values[labelFile], "file path", false))
	case domain.KindCard:
		return append(common,
			newField(labelCardNumber, values[labelCardNumber], "number", true),
			newField(labelCardHolder, values[labelCardHolder], "holder", false),
			newField(labelCardExpiry, values[labelCardExpiry], "MM/YY", false),
			newField(labelCardCVV, values[labelCardCVV], "CVV", true),
			newField(labelCardBank, values[labelCardBank], "optional", false),
		)
	case domain.KindOTP:
		return append(common,
			newField(labelOTPSecret, values[labelOTPSecret], "base32", true),
			newField(labelOTPAlgorithm, values[labelOTPAlgorithm], "SHA1", false),
			newField(labelOTPDigits, values[labelOTPDigits], "6", false),
			newField(labelOTPPeriod, values[labelOTPPeriod], "30", false),
			newField(labelOTPCounter, values[labelOTPCounter], "0", false),
		)
	}
	return common
}

func newFormModel(kindIndex int, editing bool, id string, values map[string]string, binary []byte) *formModel {
	if values == nil {
		values = map[string]string{
			labelOTPAlgorithm: "SHA1",
			labelOTPDigits:    "6",
			labelOTPPeriod:    "30",
			labelOTPCounter:   "0",
		}
	}
	f := &formModel{
		kindIndex: kindIndex,
		editing:   editing,
		id:        id,
		values:    values,
		binary:    binary,
	}
	f.fields = fieldsForKind(kinds[kindIndex], values)
	return f
}

func newFormFromEntry(entry domain.Entry) *formModel {
	values := map[string]string{
		labelTitle:    entry.Payload.Title,
		labelMetadata: entry.Payload.Metadata,
	}
	switch entry.Payload.Kind {
	case domain.KindCredential:
		values[labelLogin] = entry.Payload.Login
		values[labelPassword] = entry.Payload.Password
	case domain.KindText:
		values[labelText] = entry.Payload.Text
	case domain.KindCard:
		if entry.Payload.Card != nil {
			values[labelCardNumber] = entry.Payload.Card.Number
			values[labelCardHolder] = entry.Payload.Card.Holder
			values[labelCardExpiry] = entry.Payload.Card.Expiry
			values[labelCardCVV] = entry.Payload.Card.CVV
			values[labelCardBank] = entry.Payload.Card.BankName
		}
	case domain.KindOTP:
		if entry.Payload.OTP != nil {
			values[labelOTPSecret] = entry.Payload.OTP.Secret
			values[labelOTPAlgorithm] = entry.Payload.OTP.Algorithm
			values[labelOTPDigits] = strconv.Itoa(entry.Payload.OTP.Digits)
			values[labelOTPPeriod] = strconv.Itoa(entry.Payload.OTP.Period)
			values[labelOTPCounter] = strconv.FormatUint(entry.Payload.OTP.Counter, 10)
		}
	}
	return newFormModel(kindIndexFor(entry.Payload.Kind), true, entry.ID, values, entry.Payload.Binary)
}

func kindIndexFor(kind domain.SecretKind) int {
	for i, item := range kinds {
		if item == kind {
			return i
		}
	}
	return 0
}

func (f *formModel) syncValues() {
	for _, field := range f.fields {
		f.values[field.label] = field.input.Value()
	}
}

func (f *formModel) setKind(index int) {
	f.syncValues()
	f.kindIndex = index
	f.fields = fieldsForKind(kinds[index], f.values)
	f.focus = 0
	f.err = ""
	f.blur()
}

func (f *formModel) blur() {
	for i := range f.fields {
		f.fields[i].input.Blur()
	}
}

func (f *formModel) focusAt(index int) tea.Cmd {
	f.blur()
	f.focus = index
	if index > 0 && index <= len(f.fields) {
		return f.fields[index-1].input.Focus()
	}
	return nil
}

func (f *formModel) value(label string) string {
	return strings.TrimSpace(f.values[label])
}

func (f *formModel) build() (domain.Payload, error) {
	f.syncValues()
	kind := kinds[f.kindIndex]
	payload := domain.Payload{
		Kind:     kind,
		Title:    f.value(labelTitle),
		Metadata: f.value(labelMetadata),
	}
	if payload.Title == "" {
		return domain.Payload{}, fmt.Errorf("%s is required", labelTitle)
	}
	var err error
	switch kind {
	case domain.KindCredential:
		payload.Login = f.value(labelLogin)
		payload.Password = f.values[labelPassword]
		if payload.Login == "" || payload.Password == "" {
			return domain.Payload{}, fmt.Errorf("%s and %s are required", labelLogin, labelPassword)
		}
	case domain.KindText:
		payload.Text = f.values[labelText]
		if payload.Text == "" {
			return domain.Payload{}, fmt.Errorf("%s cannot be empty", labelText)
		}
	case domain.KindBinary:
		path := f.value(labelFile)
		if path != "" {
			payload.Binary, err = os.ReadFile(path)
			if err != nil {
				return domain.Payload{}, err
			}
		} else if f.editing && len(f.binary) > 0 {
			payload.Binary = f.binary
		} else {
			return domain.Payload{}, fmt.Errorf("%s is required", labelFile)
		}
	case domain.KindCard:
		number := f.values[labelCardNumber]
		holder := f.value(labelCardHolder)
		expiry := f.value(labelCardExpiry)
		cvv := f.values[labelCardCVV]
		if number == "" || holder == "" || expiry == "" || cvv == "" {
			return domain.Payload{}, fmt.Errorf("%s, %s, %s and %s are required", labelCardNumber, labelCardHolder, labelCardExpiry, labelCardCVV)
		}
		payload.Card = &domain.Card{
			Number: number, Holder: holder, Expiry: expiry,
			CVV: cvv, BankName: f.value(labelCardBank),
		}
	case domain.KindOTP:
		secret := f.value(labelOTPSecret)
		if secret == "" {
			return domain.Payload{}, fmt.Errorf("%s is required", labelOTPSecret)
		}
		digits, err := strconv.Atoi(f.value(labelOTPDigits))
		if err != nil {
			return domain.Payload{}, fmt.Errorf("%s: enter a number", labelOTPDigits)
		}
		period, err := strconv.Atoi(f.value(labelOTPPeriod))
		if err != nil {
			return domain.Payload{}, fmt.Errorf("%s: enter a number", labelOTPPeriod)
		}
		counter, err := strconv.ParseUint(f.value(labelOTPCounter), 10, 64)
		if err != nil {
			return domain.Payload{}, fmt.Errorf("%s: enter a number", labelOTPCounter)
		}
		algorithm := f.value(labelOTPAlgorithm)
		if algorithm == "" {
			algorithm = "SHA1"
		}
		payload.OTP = &domain.OTP{
			Secret: secret, Algorithm: algorithm,
			Digits: digits, Period: period, Counter: counter,
		}
	}
	return payload, nil
}

// View implements tea.Model.
func (m *model) View() string {
	if m.screen == screenAuth {
		return appStyle.Render(m.authView())
	}
	view := m.dashboardView()
	if m.confirm != nil {
		view = overlay(view, m.confirmView(), m.width, m.height)
	}
	if m.form != nil {
		view = overlay(view, m.formView(), m.width, m.height)
	}
	return appStyle.Render(view)
}

func (m *model) authView() string {
	status := "Existing vault"
	if m.auth.register {
		status = "New vault"
	}
	lines := []string{
		titleStyle.Render("gophkeeper"),
		"",
		mutedStyle.Render(status),
		"",
		authRow("Login", m.auth.login, m.auth.focus == 0),
		authRow("Password", m.auth.password, m.auth.focus == 1),
		"",
		mutedStyle.Render("Tab field | Enter confirm | Ctrl+R toggle mode | Esc quit"),
	}
	if m.err != "" {
		lines = append(lines, "", accentStyle.Render("! "+m.err))
	} else {
		lines = append(lines, "", mutedStyle.Render(m.notice))
	}
	form := strings.Join(lines, "\n")
	if m.width <= 0 || m.height <= 0 {
		return form
	}
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, padBlock(form))
}

func authRow(label string, input textinput.Model, focused bool) string {
	prefix := "  "
	if focused {
		prefix = accentStyle.Render("> ")
	}
	value := input.View()
	if input.EchoMode == textinput.EchoNormal && input.Value() == "" {
		value = mutedStyle.Render(input.Placeholder)
	}
	return fmt.Sprintf("%s%-10s %s", prefix, label+":", value)
}

type dashboardLayout struct {
	wide         bool
	showSide     bool
	listWidth    int
	listHeight   int
	detailWidth  int
	detailHeight int
	sideWidth    int
	sideHeight   int
}

func (m *model) layoutSpec() dashboardLayout {
	width := maxInt(m.width, 1)
	height := maxInt(m.height, 1)
	if width >= minWideDashboardWidth {
		contentHeight := maxInt(height-paneFrameWidth, 1)
		sideWidth := 0
		showSide := false
		if contentHeight >= minSidePaneHeight {
			sideWidth = sidePaneWidth
			showSide = true
		}
		frames := 2
		if showSide {
			frames = 3
		}
		availWidth := maxInt(width-frames*paneFrameWidth-sideWidth, minListPaneWidth+minDetailPaneWidth)
		listWidth := maxInt(availWidth*2/5, minListPaneWidth)
		if maxListWidth := availWidth - minDetailPaneWidth; listWidth > maxListWidth {
			listWidth = maxListWidth
		}
		return dashboardLayout{
			wide:         true,
			showSide:     showSide,
			listWidth:    listWidth,
			listHeight:   contentHeight,
			detailWidth:  availWidth - listWidth,
			detailHeight: contentHeight,
			sideWidth:    sideWidth,
			sideHeight:   contentHeight,
		}
	}
	contentWidth := maxInt(width-paneFrameWidth, 1)
	availHeight := maxInt(height-6, 2)
	listHeight := maxInt(availHeight*2/5, 1)
	detailHeight := maxInt(availHeight-listHeight, 1)
	return dashboardLayout{
		listWidth:    contentWidth,
		listHeight:   listHeight,
		detailWidth:  contentWidth,
		detailHeight: detailHeight,
	}
}

func (m *model) dashboardView() string {
	layout := m.layoutSpec()
	status := m.client.Status()
	header := fmt.Sprintf("gophkeeper   %s   entries %d   unsynced %d   cursor %d",
		status.Login, status.Entries, status.Dirty, status.Cursor)
	listPane := m.listView()
	detailPane := m.detailView()
	var body string
	if layout.wide {
		if layout.showSide {
			body = lipgloss.JoinHorizontal(lipgloss.Top, listPane, detailPane, m.sideView())
		} else {
			body = lipgloss.JoinHorizontal(lipgloss.Top, listPane, detailPane)
		}
	} else {
		body = lipgloss.JoinVertical(lipgloss.Left, listPane, detailPane)
	}
	footer := m.footerView()
	return lipgloss.JoinVertical(lipgloss.Left, headerStyle.Render(clipRunes(header, maxInt(m.width, 1))), body, footer)
}

func (m *model) listView() string {
	layout := m.layoutSpec()
	style := paneStyle
	if m.focus == focusList {
		style = activePaneStyle
	}
	lines := []string{titleStyle.Render("Entries"), ""}
	if len(m.entries) == 0 {
		lines = append(lines, mutedStyle.Render("No entries."), mutedStyle.Render("Press a to add the first one."))
	} else {
		for i, entry := range m.entries {
			lines = append(lines, m.listRow(entry, i, layout.listWidth))
		}
	}
	return renderPane(style, strings.Join(lines, "\n"), layout.listWidth, layout.listHeight)
}

func (m *model) listRow(entry domain.Entry, index, width int) string {
	marker := "  "
	if index == m.cursor {
		marker = "> "
	}
	row := marker + ansi.Truncate(entry.Payload.Title, maxInt(width-2, 1), "...")
	if titleWidth := width - 26; titleWidth >= 8 {
		row = fmt.Sprintf("%s%-11s %-*s %s", marker, entry.Payload.Kind.String(), titleWidth,
			ansi.Truncate(entry.Payload.Title, titleWidth, "..."), entry.UpdatedAt.Format("01-02 15:04"))
	}
	row = ansi.Truncate(row, width, "...")
	if index == m.cursor {
		return accentStyle.Render(row)
	}
	return rowStyle.Render(row)
}

func (m *model) detailView() string {
	layout := m.layoutSpec()
	style := paneStyle
	if m.focus == focusDetail {
		style = activePaneStyle
	}
	entry, ok := m.selected()
	if !ok {
		lines := []string{titleStyle.Render("Details"), "", mutedStyle.Render("No entry selected."), mutedStyle.Render("j/k selects an entry, a adds one.")}
		return renderPane(style, strings.Join(lines, "\n"), layout.detailWidth, layout.detailHeight)
	}
	lines := []string{
		titleStyle.Render("Details"),
		"",
		fieldLine("Type", entry.Payload.Kind.String()),
		fieldLine("Title", entry.Payload.Title),
		fieldLine("ID", entry.ID),
		fieldLine("Updated", entry.UpdatedAt.Format("2006-01-02 15:04")),
	}
	if entry.Payload.Metadata != "" {
		lines = append(lines, fieldLine("Metadata", entry.Payload.Metadata))
	}
	lines = append(lines, "")
	switch entry.Payload.Kind {
	case domain.KindCredential:
		lines = append(lines,
			fieldLine("Login", entry.Payload.Login),
			fieldLine("Password", m.secretValue(entry.Payload.Password)),
		)
	case domain.KindText:
		lines = append(lines, fieldLine("Text", entry.Payload.Text))
	case domain.KindBinary:
		lines = append(lines,
			fieldLine("Size", fmt.Sprintf("%d bytes", len(entry.Payload.Binary))),
			mutedStyle.Render("Use the get command to view the contents."),
		)
	case domain.KindCard:
		if entry.Payload.Card != nil {
			card := entry.Payload.Card
			number := maskCard(card.Number)
			if m.reveal {
				number = card.Number
			}
			lines = append(lines,
				fieldLine("Number", number),
				fieldLine("Holder", card.Holder),
				fieldLine("Expiry", card.Expiry),
				fieldLine("CVV", m.secretValue(card.CVV)),
				fieldLine("Bank", card.BankName),
			)
		}
	case domain.KindOTP:
		if entry.Payload.OTP != nil {
			otp := entry.Payload.OTP
			lines = append(lines,
				fieldLine("Secret", m.secretValue(otp.Secret)),
				fieldLine("Algorithm", otp.Algorithm),
				fieldLine("Digits", strconv.Itoa(otp.Digits)),
			)
			if otp.Period > 0 {
				lines = append(lines, fieldLine("Period", fmt.Sprintf("%d s", otp.Period)))
			} else {
				lines = append(lines, fieldLine("Counter", strconv.FormatUint(otp.Counter, 10)))
			}
			if m.otpID == entry.ID && m.otpCode != "" {
				lines = append(lines, "", fieldLine("Code", accentStyle.Render(m.otpCode)))
			}
		}
	}
	lines = append(lines, "",
		mutedStyle.Render("Space reveal | Ctrl+C copy"),
		mutedStyle.Render("o OTP code | e edit | d delete"),
	)
	return renderPane(style, strings.Join(lines, "\n"), layout.detailWidth, layout.detailHeight)
}

func (m *model) sideView() string {
	layout := m.layoutSpec()
	if !layout.showSide {
		return ""
	}
	status := m.client.Status()
	focus := "list"
	if m.focus == focusDetail {
		focus = "details"
	}
	lines := []string{
		titleStyle.Render("Status"),
		"",
		fieldLine("Login", status.Login),
		fieldLine("Entries", strconv.Itoa(status.Entries)),
		fieldLine("Pending", strconv.Itoa(status.Dirty)),
		fieldLine("Focus", focus),
		"",
		titleStyle.Render("Keys"),
		"",
		"j/k select",
		"Tab pane",
		"a add",
		"e edit",
		"d delete",
		"o OTP code",
		"Ctrl+C copy",
		"s sync",
		"l logout",
		"q quit",
	}
	if layout.sideHeight < len(lines) {
		compact := make([]string, 0, len(lines))
		for _, line := range lines {
			if strings.TrimSpace(line) != "" {
				compact = append(compact, line)
			}
		}
		lines = compact
	}
	if layout.sideHeight < len(lines) && len(lines) > 0 {
		lines = lines[1:]
	}
	if layout.sideHeight < len(lines) {
		for i, line := range lines {
			if strings.Contains(line, "Keys") {
				lines = append(lines[:i], lines[i+1:]...)
				break
			}
		}
	}
	return renderPane(paneStyle, strings.Join(lines, "\n"), layout.sideWidth, layout.sideHeight)
}

func (m *model) footerView() string {
	line := m.notice
	if m.err != "" {
		line = "! " + m.err + "   s retry"
	}
	if m.busy {
		line = m.notice
	}
	return mutedStyle.Render(clipRunes(" "+line, maxInt(m.width, 1)))
}

func (m *model) secretValue(value string) string {
	if value == "" {
		return ""
	}
	if m.reveal {
		return value
	}
	return "********"
}

func (m *model) copySelectedSecret() {
	m.err = ""
	entry, ok := m.selected()
	if !ok {
		m.notice = "Select an entry first"
		return
	}
	label, value, ok := m.copyableSecret(entry)
	if !ok {
		m.notice = "Selected entry has no copyable secret"
		return
	}
	write := m.writeClipboard
	if write == nil {
		write = clipboard.WriteAll
	}
	if err := write(value); err != nil {
		m.notice = "Copy failed: " + err.Error()
		return
	}
	m.notice = label + " copied"
}

func (m *model) copyableSecret(entry domain.Entry) (string, string, bool) {
	switch entry.Payload.Kind {
	case domain.KindCredential:
		return "Password", entry.Payload.Password, entry.Payload.Password != ""
	case domain.KindText:
		return "Text", entry.Payload.Text, entry.Payload.Text != ""
	case domain.KindCard:
		if entry.Payload.Card == nil {
			return "", "", false
		}
		return "Card number", entry.Payload.Card.Number, entry.Payload.Card.Number != ""
	case domain.KindOTP:
		if entry.Payload.OTP == nil {
			return "", "", false
		}
		if m.otpID == entry.ID && m.otpCode != "" {
			return "OTP code", m.otpCode, true
		}
		return "OTP secret", entry.Payload.OTP.Secret, entry.Payload.OTP.Secret != ""
	}
	return "", "", false
}

func (m *model) confirmView() string {
	lines := []string{
		titleStyle.Render("Delete entry"),
		"",
		fmt.Sprintf("Delete %q?", m.confirm.title),
		"",
		mutedStyle.Render("y confirm | n cancel"),
	}
	return modalStyle.Render(strings.Join(lines, "\n"))
}

func (m *model) formView() string {
	lines := []string{
		titleStyle.Render(formTitle(m.form)),
		"",
	}
	kindPrefix := "  "
	if m.form.focus == 0 {
		kindPrefix = accentStyle.Render("> ")
	}
	lines = append(lines,
		fmt.Sprintf("%s%s: %s", kindPrefix, "Type", mutedStyle.Render("left/right")),
		"  "+accentStyle.Render(kinds[m.form.kindIndex].String()),
		"",
	)
	for i, field := range m.form.fields {
		prefix := "  "
		if m.form.focus == i+1 {
			prefix = accentStyle.Render("> ")
		}
		lines = append(lines, fmt.Sprintf("%s%-14s %s", prefix, field.label+":", field.input.View()))
	}
	lines = append(lines, "", mutedStyle.Render("Tab field | Enter save | Esc cancel"))
	if m.form.err != "" {
		lines = append(lines, "", accentStyle.Render("! "+m.form.err))
	}
	return modalStyle.Render(strings.Join(lines, "\n"))
}

func formTitle(f *formModel) string {
	if f.editing {
		return "Edit entry"
	}
	return "Add entry"
}

func fieldLine(label, value string) string {
	return fmt.Sprintf("%-12s %s", label+":", value)
}

func maskCard(number string) string {
	if len(number) < 4 {
		return "****"
	}
	return "**** **** **** " + number[len(number)-4:]
}

func overlay(base, modal string, width, height int) string {
	if width <= 0 || height <= 0 {
		return modal
	}
	return lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center, modal)
}

func padBlock(value string) string {
	lines := strings.Split(value, "\n")
	width := 0
	for _, line := range lines {
		width = maxInt(width, lipgloss.Width(line))
	}
	for i, line := range lines {
		if gap := width - lipgloss.Width(line); gap > 0 {
			lines[i] = line + strings.Repeat(" ", gap)
		}
	}
	return strings.Join(lines, "\n")
}

func renderPane(style lipgloss.Style, content string, width, height int) string {
	width = maxInt(width, 1)
	height = maxInt(height, 1)
	return style.Width(width + panePaddingWidth).Height(height).Render(fitLines(content, width, height))
}

func fitLines(value string, width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	lines := strings.Split(value, "\n")
	if len(lines) > height {
		lines = lines[:height]
	}
	for i, line := range lines {
		lines[i] = ansi.Truncate(line, width, "...")
	}
	return strings.Join(lines, "\n")
}

func clipRunes(value string, width int) string {
	if width <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 3 {
		return string(runes[:width])
	}
	return string(runes[:width-3]) + "..."
}

func maxInt(a, b int) int {
	if b > a {
		return b
	}
	return a
}
