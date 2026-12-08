package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestHelpOverlayToggle(t *testing.T) {
	m := NewModel("cid", "target.example", "find bugs")
	sized, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = sized.(Model)

	// '?' opens the overlay.
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = nm.(Model)
	if !m.showHelp {
		t.Fatal("'?' should open the help overlay")
	}
	out := m.View()
	for _, want := range []string{"KEYS", "LEGEND", "restart", "critical", "verified"} {
		if !strings.Contains(out, want) {
			t.Errorf("help overlay missing %q", want)
		}
	}

	// '?' again closes it.
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if nm.(Model).showHelp {
		t.Error("'?' again should close the help overlay")
	}
}

func TestHelpOverlayEscCloses(t *testing.T) {
	m := NewModel("cid", "t", "o")
	sized, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = sized.(Model)
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = nm.(Model)
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if nm.(Model).showHelp {
		t.Error("esc should close the help overlay")
	}
}

func TestFooterAdvertisesHelp(t *testing.T) {
	m := NewModel("cid", "t", "o")
	sized, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = sized.(Model)
	if !strings.Contains(m.View(), ":help") {
		t.Error("footer should advertise the :help key")
	}
}
