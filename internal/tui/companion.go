package tui

import (
	"fmt"
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/mevarx/Skinner/internal/safetext"
)

// renderHalfBlockSprite renders a 2D pixel grid using Unicode upper/lower half
// blocks (▀, ▄, █) at 2x vertical resolution. Spaces and '.' are transparent.
func renderHalfBlockSprite(grid []string, pal map[rune]color.Color) string {
	if len(grid) == 0 {
		return ""
	}
	runeRows := make([][]rune, len(grid))
	maxW := 0
	for i, row := range grid {
		r := []rune(row)
		runeRows[i] = r
		if len(r) > maxW {
			maxW = len(r)
		}
	}
	if len(runeRows)%2 == 1 {
		runeRows = append(runeRows, make([]rune, maxW))
	}

	out := make([]string, 0, len(runeRows)/2)
	for y := 0; y < len(runeRows); y += 2 {
		topRow := runeRows[y]
		botRow := runeRows[y+1]
		var line strings.Builder
		for x := 0; x < maxW; x++ {
			var topR, botR rune
			if x < len(topRow) {
				topR = topRow[x]
			}
			if x < len(botRow) {
				botR = botRow[x]
			}
			topC, hasTop := pal[topR]
			botC, hasBot := pal[botR]
			switch {
			case !hasTop && !hasBot:
				line.WriteByte(' ')
			case hasTop && !hasBot:
				line.WriteString(lipgloss.NewStyle().Foreground(topC).Render("▀"))
			case !hasTop && hasBot:
				line.WriteString(lipgloss.NewStyle().Foreground(botC).Render("▄"))
			case topR == botR:
				line.WriteString(lipgloss.NewStyle().Foreground(topC).Render("█"))
			default:
				line.WriteString(lipgloss.NewStyle().Foreground(topC).Background(botC).Render("▀"))
			}
		}
		out = append(out, line.String())
	}
	return strings.Join(out, "\n")
}

// activeToolName returns the most recently created live tool call's display name.
func (m *Model) activeToolName() string {
	var newest *toolCard
	for _, tc := range m.pendingTools {
		if tc == nil {
			continue
		}
		if newest == nil || tc.index > newest.index {
			newest = tc
		}
	}
	if newest == nil || newest.index < 0 || newest.index >= len(m.messages) {
		return ""
	}
	raw := strings.TrimPrefix(safetext.Sanitize(m.messages[newest.index].Label), "🔧 ")
	if newest.target != "" {
		raw += "  " + newest.target
	}
	return strings.Join(strings.Fields(raw), " ")
}

// renderCompanionStage keeps the same skull and footprint in all states.
// Only the activity signal animates; the text remains readable without motion.
func (m *Model) renderCompanionStage(width int) string {
	if m.height < 18 || width < 34 {
		return ""
	}
	now := msgNow()
	frame := 0
	if m.decorativeMotion() {
		frame = int(clockFrame(now))
	}
	t := activeTheme.Tokens
	ink, signal, label := t.FgSubtle, "[ · · · ]", "ready"
	state := m.mascot.state
	if m.orch.cfg.Enabled && (m.streaming || m.orch.activeCount() > 0) && state != mascotSuccess && state != mascotError {
		subProv := m.orch.cfg.SubagentProvider
		if subProv == "" {
			subProv = m.providerName
		}
		ink = t.Info
		signal = []string{"[ ◇ ◈ ◇ ]", "[ ◈ ◇ ◈ ]"}[(frame/3)%2]
		label = fmt.Sprintf("orchestrating · %d/%d agents · %s", m.orch.activeCount(), max(1, m.orch.totalCount()), subProv)
	} else {
		switch state {
		case mascotThinking:
			ink = t.Secondary
			signal = []string{"[ ▪ · · ]", "[ · ▪ · ]", "[ · · ▪ ]"}[(frame/5)%3]
			label = "thinking"
			if !m.turnStarted.IsZero() && now.After(m.turnStarted) {
				label += " · " + formatTurnElapsed(now.Sub(m.turnStarted))
			}
		case mascotWorking:
			if toolName := m.activeToolName(); toolName != "" {
				ink, label = t.Warning, "running · "+toolName
				signal = []string{"[ ━ · · ]", "[ ━ ━ · ]"}[(frame/3)%2]
			} else {
				ink, label = t.Secondary, "writing"
				signal = []string{"[ ▂ ▄ ▆ ]", "[ ▄ ▆ ▂ ]", "[ ▆ ▂ ▄ ]"}[(frame/2)%3]
				if tps, ok := m.currentTokPerSec(now); ok {
					label += fmt.Sprintf(" · %.0f tok/s", tps)
				}
			}
		case mascotSuccess:
			ink, signal, label = t.Success, "[ ━ ✓ ━ ]", "done"
			if m.lastTurn.Elapsed > 0 {
				label += " · " + formatTurnElapsed(m.lastTurn.Elapsed)
			}
		case mascotError:
			ink, signal, label = t.Error, "[ ━ ! ━ ]", "turn failed"
		}
	}
	rows, textRow := composerSkullRows, 1
	if m.height < 28 {
		rows, textRow = shortSkullRows, 0
	}
	if m.height < 23 {
		rows = miniSkullRows
	}
	style := lipgloss.NewStyle().Foreground(ink)
	var view strings.Builder
	for i, art := range rows {
		if i > 0 {
			view.WriteByte('\n')
		}
		line := " " + art
		switch i {
		case textRow:
			line += "  " + style.Render(signal)
		case textRow + 1:
			line += "  " + style.Bold(true).Render(truncateToWidth(label, max(0, width-cellWidth(art)-3)))
		}
		view.WriteString(padCellWidth(line, width))
	}
	return view.String()
}

// alignLeftRight joins left and right segments with spaces so total width
// fits cleanly up to width (never exceeding width).
func alignLeftRight(left, right string, width int) string {
	lw := lipgloss.Width(left)
	rw := lipgloss.Width(right)
	if rw == 0 {
		if lw >= width {
			return truncateToWidth(left, width)
		}
		return padCellWidth(left, width)
	}
	if lw+1+rw > width {
		avail := max(0, width-1-rw)
		left = truncateToWidth(left, avail)
		lw = lipgloss.Width(left)
	}
	gap := max(1, width-lw-rw)
	return left + strings.Repeat(" ", gap) + right
}

// padCellWidth pads a styled string on the right with spaces to reach width.
func padCellWidth(s string, width int) string {
	w := lipgloss.Width(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}
