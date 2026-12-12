package tui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
)

// Composer faces are independently drawn to preserve eye separation and the brim.
var companionPalette = map[rune]color.Color{
	'Y': lipgloss.Color("#f2b842"),
	'L': lipgloss.Color("#ffdf82"),
	'r': lipgloss.Color("#d42c32"),
	'v': lipgloss.Color("#7b222b"),
	'E': lipgloss.Color("#fff1da"),
	'b': lipgloss.Color("#30262b"),
	'o': lipgloss.Color("#151218"),
}

var composerSkull = []string{
	"....LYYYYYYL....",
	"...LYYYYYYYYL...",
	"..vrrrrrrrrrrv..",
	"LYYYYYYYYYYYYYYL",
	"...bEooEEooEb...",
	"...bEooEEooEb...",
	"....bEEEEEEb....",
	".....EbEEbE.....",
}

var shortSkull = []string{
	"....LYYYYYYL....",
	"...LYYYYYYYYL...",
	"..vrrrrrrrrrrv..",
	"LYYYYYYYYYYYYYYL",
	"..bEEooEEooEEb..",
	"...bEEEEEEEEb...",
}

var miniSkull = []string{
	"..LYYYYYL...",
	"..YrrrrrrY..",
	"..bEoEEoEb..",
	"...bEEEEb...",
}

// Render the fixed palette once. The composer reuses these rows on every view.
var (
	composerSkullRows = strings.Split(renderHalfBlockSprite(composerSkull, companionPalette), "\n")
	shortSkullRows    = strings.Split(renderHalfBlockSprite(shortSkull, companionPalette), "\n")
	miniSkullArt      = renderHalfBlockSprite(miniSkull, companionPalette)
	miniSkullRows     = strings.Split(miniSkullArt, "\n")
)
