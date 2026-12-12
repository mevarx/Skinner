package tui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
)

// The large portrait is a terminal-cell reduction of assets/mascot-front.svg.
// Smaller faces are independently drawn to preserve eye separation and the brim.
var companionPalette = map[rune]color.Color{
	'Y': lipgloss.Color("#f2b842"),
	'L': lipgloss.Color("#ffdf82"),
	'O': lipgloss.Color("#cd8835"),
	'N': lipgloss.Color("#9f612a"),
	'n': lipgloss.Color("#c68a33"),
	'A': lipgloss.Color("#35211c"),
	'r': lipgloss.Color("#d42c32"),
	'R': lipgloss.Color("#ef5148"),
	'v': lipgloss.Color("#7b222b"),
	'E': lipgloss.Color("#fff1da"),
	'S': lipgloss.Color("#e5cdb0"),
	's': lipgloss.Color("#c7ac92"),
	'q': lipgloss.Color("#a48c79"),
	'b': lipgloss.Color("#30262b"),
	'o': lipgloss.Color("#151218"),
	'D': lipgloss.Color("#ba282c"),
	'J': lipgloss.Color("#d54c42"),
	'j': lipgloss.Color("#892127"),
	'k': lipgloss.Color("#3e2028"),
	'U': lipgloss.Color("#4b75b7"),
	'u': lipgloss.Color("#91b5e6"),
}

var fieldSkull = []string{
	".................AAAA.................",
	"..............kNnYYYOnNk..............",
	"............ANYLLYYYYYYYNA............",
	"...........kYLLYYYYYYYYYYnk...........",
	"..........kYLLYYYYYYYYYYYOOk..........",
	".........kYLLYYYYYYYYYYYYYOnk.........",
	".........nLLYOnNNDDDDNNnOYOON.........",
	"........kYONJJJRRRRRRRRJJDNNOk........",
	"........vDJRJrrrrrrrrrrrrJRJDv........",
	"........DrDDjjjjjjjjjjjjjjDDrD........",
	".....AAvNNNnnnnnnnnnnnnnnnnNNNvAA.....",
	"..AvnYLLLLLYYYYYYYYYYYYYYYYLLLLYYNvA..",
	".AnYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYnA.",
	".kYYYYYYYYYYOOnNNNNNNNNnOOYYYYYYYYYYk.",
	"..vnOOYYYOOnNvvNqqqqqqNvvNnOOYYYOOnv..",
	"..AAvNnOOnvNsSEEEEEEEEEEEsqvnOOnNvAA..",
	"....AkkkvNSEEqbNEEEEEENbqEESNvkkkA....",
	"......AkkSEEsoooqEEEEqooosESskkA......",
	".........sEENooobEEEEboooNESs.........",
	".........qEENooobEEEEboooNESq.........",
	".........bEEqoooNEEEENoooqSSk.........",
	"..........qEENbbSEEEESbbNSSq..........",
	"...........qEESEEEEEEEESSSN...........",
	"............bNEEEEEEEESsNb............",
	"..............sEESEEEESb..............",
	"............kkkSNqEqqEqkkk............",
	".........kvjDrvvjkvkkkDjDDjvk.........",
	".......kjDrJJJJjJjvjvJJjJJJrDjk.......",
	"......kDDjJJJJJjJJvvJJvJJJJJjDDk......",
	".....kNuuNJJJJJDjJJJJvDJJJJJNuuNk.....",
	".....UuUUjJJJJJDvJJJjDDJJJJJjUUuU.....",
	"....bUUuuDJJJJDDvJJDjDDDJJJJDuuUUb....",
	"....bUuuuDJJJJDjjJJvDDDDJJJJDuuuUb....",
	"......kvvkjjjvvkjjkvvvvvvjjjkvvk......",
}

var midSkull = []string{
	"......LYYYYYYL......",
	".....LYYYYYYYYL.....",
	"....LYYYYYYYYYYL....",
	"....vrrrrrrrrrrv....",
	".LYYYYYYYYYYYYYYYYL.",
	"..NYYsEEEEEEEEsYYN..",
	"....bEEooEEooEEb....",
	"....bEEooEEooEEb....",
	".....bEEEEEEEEb.....",
	"......bEbEEbEb......",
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
	fieldSkullArt     = renderHalfBlockSprite(fieldSkull, companionPalette)
	midSkullArt       = renderHalfBlockSprite(midSkull, companionPalette)
	composerSkullRows = strings.Split(renderHalfBlockSprite(composerSkull, companionPalette), "\n")
	shortSkullRows    = strings.Split(renderHalfBlockSprite(shortSkull, companionPalette), "\n")
	miniSkullArt      = renderHalfBlockSprite(miniSkull, companionPalette)
	miniSkullRows     = strings.Split(miniSkullArt, "\n")
)
