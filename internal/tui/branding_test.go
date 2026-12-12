package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestSkinnerWelcomeBranding(t *testing.T) {
	wide := ansi.Strip(renderBannerWithProviderState("", "", "dev", 100, 0, false))
	if !strings.Contains(wide, "█▀▀ █ █ █ █▄ █ █▄ █ █▀▀ █▀█") {
		t.Errorf("wide welcome does not draw the SKINNER wordmark:\n%s", wide)
	}
	compact := ansi.Strip(renderBannerWithProviderState("", "", "dev", 48, 0, false))
	if !strings.Contains(compact, "Skinner") {
		t.Errorf("compact welcome does not show Skinner:\n%s", compact)
	}
}
