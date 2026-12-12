package tui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/mevarx/Skinner/internal/config"
)

func TestFieldTerminalThemeChoices(t *testing.T) {
	var names []string
	for _, entry := range ThemeCatalog() {
		names = append(names, entry.Name)
	}
	if want := []string{"skinner", "phosphor", "amber"}; !slices.Equal(names, want) {
		t.Errorf("theme catalog = %q, want %q", names, want)
	}
	if DefaultThemeName != "skinner" {
		t.Errorf("default theme = %q, want skinner", DefaultThemeName)
	}
}

func TestFieldTerminalLeavesLegacyThemeFilesUntouched(t *testing.T) {
	isolateThemeConfig(t)
	restoreTheme(t)
	t.Setenv("SKINNER_THEME", "")
	dir := filepath.Join(config.ConfigDir(), "themes")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "custom.json")
	const original = `{"base":"skinner","primary":"#123456"}`
	if err := os.WriteFile(legacy, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := len(themeListItems()); got != 3 {
		t.Errorf("picker should offer three entries with a legacy file present, got %d", got)
	}
	if _, err := ResolveTheme("custom"); err == nil {
		t.Error("a legacy file is still selectable as a fourth theme")
	}
	if got := ApplyThemeSettings("custom").Name; got != DefaultThemeName {
		t.Errorf("startup with a legacy custom selection used %q", got)
	}
	if data, err := os.ReadFile(legacy); err != nil || string(data) != original {
		t.Errorf("legacy file changed or disappeared: %v", err)
	}
}

func TestFieldTerminalMascotRendersFrontFacing(t *testing.T) {
	restoreTheme(t)
	if _, err := ActivateTheme(DefaultThemeName); err != nil {
		t.Fatal(err)
	}
	art := renderPixelMascot()
	if lipgloss.Width(art) != 38 || lipgloss.Height(art) != 17 {
		t.Errorf("boot portrait should fit 38×17 cells, got %d×%d", lipgloss.Width(art), lipgloss.Height(art))
	}
	for name, hex := range map[string]string{
		"straw": "#f2b842", "red band": "#d42c32", "bone": "#fff1da",
		"jacket": "#ba282c", "blue trim": "#4b75b7", "eye sockets": "#151218",
	} {
		ink := lipgloss.Color(hex)
		if !strings.Contains(art, sgrFg(ink)) && !strings.Contains(art, sgrBg(ink)) {
			t.Errorf("boot skull lacks its %s", name)
		}
	}
	if strings.Contains(art, sgrFg(lipgloss.Color("#88818b"))) || strings.Contains(art, sgrBg(lipgloss.Color("#88818b"))) {
		t.Error("the retired anchor is still rendered")
	}
	m := newTestModel(nil)
	m.height = 24
	for _, state := range []mascotState{mascotIdle, mascotThinking, mascotWorking, mascotSuccess, mascotError} {
		m.mascot.setState(state, msgNow())
		view := m.renderCompanionStage(48)
		for _, hex := range []string{"#f2b842", "#d42c32", "#fff1da", "#151218"} {
			ink := lipgloss.Color(hex)
			if !strings.Contains(view, sgrFg(ink)) && !strings.Contains(view, sgrBg(ink)) {
				t.Errorf("composer skull lost hat color %s in %v", hex, state)
			}
		}
		rows := strings.Split(view, "\n")
		if len(rows) != 3 || lipgloss.Width(view) > 48 {
			t.Errorf("composer skull broke its footprint in %v: %q", state, view)
		}
	}
}

func TestMidWidthPortraitKeepsItsQuickStartVisible(t *testing.T) {
	view := renderBannerWithProviderState("", "", "dev", 58, 9, false)
	if h := lipgloss.Height(view); h > 9 {
		t.Errorf("mid-width welcome needs %d rows; only nine are available in a compact viewport", h)
	}
	for _, key := range []string{"/provider", "/theme", "/help"} {
		if !strings.Contains(stripANSI(view), key) {
			t.Errorf("mid-width welcome lost %s", key)
		}
	}
}

func TestWelcomeFitsViewportOnWideButShortTerminal(t *testing.T) {
	m := drive(newTestModel(nil), tea.WindowSizeMsg{Width: 82, Height: 23})
	if got, available := lipgloss.Height(m.renderMessages()), m.viewport.Height(); got > available {
		t.Errorf("welcome needs %d rows but viewport only has %d", got, available)
	}
	visible := stripANSI(m.View().Content)
	if !strings.Contains(visible, "Field terminal") || !strings.Contains(visible, "/theme    /help") {
		t.Error("short viewport hid the terminal heading or quick-start keys")
	}
}
