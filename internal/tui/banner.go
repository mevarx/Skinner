package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
)

// renderPixelMascot draws the front-facing welcome portrait.
func renderPixelMascot() string {
	return fieldSkullArt
}

// renderSkinnerBlockLogo draws a crisp 3-line geometric block-letter SKINNER wordmark
// with a horizontal theme gradient.
func renderSkinnerBlockLogo() string {
	lines := []string{
		"█▀▀ █ █ █ █▄ █ █▄ █ █▀▀ █▀█",
		"▀▀█ █▀▄ █ █ ▀█ █ ▀█ █▀▀ █▀▄",
		"▀▀▀ ▀ ▀ ▀ ▀  ▀ ▀  ▀ ▀▀▀ ▀ ▀",
	}
	maxW := lipgloss.Width(lines[0])
	shades := lipgloss.Blend1D(max(2, maxW), activeTheme.Tokens.Primary, activeTheme.Tokens.Secondary)
	out := make([]string, len(lines))
	for r, line := range lines {
		var b strings.Builder
		colIdx := 0
		for _, ch := range line {
			c := shades[min(colIdx, len(shades)-1)]
			b.WriteString(lipgloss.NewStyle().Foreground(c).Bold(true).Render(string(ch)))
			colIdx++
		}
		out[r] = b.String()
	}
	return strings.Join(out, "\n")
}

func formatVersionLabel(version string) string {
	if version == "" || version == "dev" || strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

// renderBannerWithProviderState chooses the largest portrait and shortcut layout
// that fits the available transcript space. A nonpositive height is unconstrained.
func renderBannerWithProviderState(providerName, modelName, version string, width, height int, providerConfigured bool) string {
	if width == 0 || width >= 80 {
		banner := renderBannerCard(providerName, modelName, version, width, providerConfigured, true)
		if height <= 0 || lipgloss.Height(banner) <= height {
			return banner
		}
	}
	if width >= 54 {
		banner := renderBannerCard(providerName, modelName, version, width, providerConfigured, false)
		if height <= 0 || lipgloss.Height(banner) <= height {
			return banner
		}
	}
	return renderCompactBanner(providerName, modelName, version, width)
}

func renderBannerCard(providerName, modelName, version string, termWidth int, providerConfigured, wide bool) string {
	tagline := bannerTaglineStyle.Render("Field terminal")
	chips := renderSessionChips(providerName, modelName, version)
	style := bannerCardStyle.Padding(0, 2)

	var cardBody string
	if wide {
		detailWidth := 31
		if termWidth > 0 {
			detailWidth = min(detailWidth, termWidth-lipgloss.Width(renderPixelMascot())-10)
		}
		title := lipgloss.JoinVertical(lipgloss.Left,
			renderSkinnerBlockLogo(), tagline, "", truncateToWidth(chips, detailWidth), "",
			bannerDividerStyle.Render(strings.Repeat("─", detailWidth)),
			renderBannerQuickStart(providerConfigured),
		)
		cardBody = lipgloss.JoinHorizontal(lipgloss.Center, renderPixelMascot(), "    ", title)
	} else {
		titleWidth := max(1, termWidth-lipgloss.Width(midSkullArt)-9)
		title := lipgloss.JoinVertical(lipgloss.Left,
			gradientWordmark(20), tagline, truncateToWidth(chips, titleWidth),
		)
		meta := lipgloss.JoinHorizontal(lipgloss.Center, midSkullArt, "   ", title)
		modelKey, _ := bannerModelCommand(providerConfigured)
		grid := bannerKeyStyle.Render(modelKey + "    /theme    /help")
		divider := bannerDividerStyle.Render(strings.Repeat("─", max(cellWidth(meta), cellWidth(grid))))
		cardBody = lipgloss.JoinVertical(lipgloss.Left, meta, divider, grid)
	}

	card := style.Render(cardBody)
	if termWidth > lipgloss.Width(card) {
		card = lipgloss.NewStyle().
			Width(termWidth).
			Align(lipgloss.Center).
			Render(card)
	} else if termWidth > 0 {
		card = lipgloss.NewStyle().MaxWidth(termWidth).Render(card)
	}
	return card
}

// Naming the endpoint here avoids discovering the wrong one mid-task.
func renderSessionChips(providerName, modelName, version string) string {
	chip := func(style lipgloss.Style, value string) string {
		if value == "" {
			return ""
		}
		return style.Render(value)
	}

	var parts []string
	if verChip := chip(chipVersionStyle, formatVersionLabel(version)); verChip != "" {
		parts = append(parts, verChip)
	}
	if providerName == "" {
		parts = append(parts, chip(chipProviderStyle, "no provider connected"))
	} else {
		if pChip := chip(chipProviderStyle, providerName); pChip != "" {
			parts = append(parts, pChip)
		}
		if mChip := chip(chipModelStyle, modelName); mChip != "" {
			parts = append(parts, mChip)
		}
	}
	return strings.Join(parts, " ")
}

func bannerModelCommand(providerConfigured bool) (key, label string) {
	if providerConfigured {
		return "/model", "switch model"
	}
	return "/provider", "choose provider"
}

func renderBannerQuickStart(providerConfigured bool) string {
	entry := func(key, desc string) string {
		k := bannerKeyStyle.Render(fmt.Sprintf("%-9s", key))
		d := bannerDescStyle.Render(fmt.Sprintf("%-16s", desc))
		return k + " " + d
	}
	secondCmd, secondDesc := bannerModelCommand(providerConfigured)
	rows := []string{
		entry(secondCmd, secondDesc),
		entry("/theme", "terminal palette"),
		entry("/help", "all commands"),
	}
	return strings.Join(rows, "\n")
}

// Keep the skull and a useful next action even on a small terminal.
func renderCompactBanner(providerName, modelName, version string, termWidth int) string {
	center := lipgloss.NewStyle().Align(lipgloss.Center).Width(termWidth)
	link := providerName
	if modelName != "" {
		link += " / " + modelName
	}
	if providerName == "" {
		link = "Connect a model with /provider"
	}
	studio := lipgloss.JoinHorizontal(lipgloss.Center,
		miniSkullArt,
		"  "+compactTitleStyle.Render("Skinner"),
	)
	return center.Render(studio) + "\n" + center.Render(compactMutedStyle.Render("Field terminal")) + "\n" +
		center.Render(compactFaintStyle.Render(truncateToWidth(link, termWidth))) + "\n" +
		center.Render(compactFaintStyle.Render(formatVersionLabel(version)+"  /help"))
}
