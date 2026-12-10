package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestPadBlockEqualizesLines(t *testing.T) {
	block := "Login\n" + accentStyle.Render("> ") + "Password\nx"
	padded := padBlock(block)
	lines := strings.Split(padded, "\n")
	want := lipgloss.Width(lines[0])
	for _, line := range lines[1:] {
		if got := lipgloss.Width(line); got != want {
			t.Fatalf("line widths differ: %d != %d", got, want)
		}
	}
}

func TestAuthFormLabelsAlign(t *testing.T) {
	m := newModel(testClient(t))
	m.width = 100
	m.height = 30

	view := m.View()
	login := strings.Index(view, "Login")
	password := strings.Index(view, "Password")
	if login < 0 || password < 0 {
		t.Fatalf("labels missing: %q", view)
	}
	loginCol := lipgloss.Width(view[:login])
	passwordCol := lipgloss.Width(view[:password])
	if loginCol != passwordCol {
		t.Fatalf("label columns differ: Login=%d Password=%d", loginCol, passwordCol)
	}
}
