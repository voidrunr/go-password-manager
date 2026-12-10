package tui

import (
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestStylesDoNotSetBackground(t *testing.T) {
	styles := map[string]lipgloss.Style{
		"app":        appStyle,
		"modal":      modalStyle,
		"pane":       paneStyle,
		"activePane": activePaneStyle,
	}
	for name, style := range styles {
		if _, ok := style.GetBackground().(lipgloss.NoColor); !ok {
			t.Errorf("%s sets a background color", name)
		}
	}
}
