// Built-in theme definitions, expressed as data: token name to colour spec.
// Values are design constants; the default theme refers to named palette
// colours so the names remain the contract.
package tui

// themeDef is a built-in theme expressed as data. Tokens left out are filled
// by the derivation rules (diff bands, diff inks, destructive_subtle).
type themeDef struct {
	name    string
	label   string
	light   bool
	palette map[string]string
	patch   overridePatch
}

// overridePatch carries optional built-in exceptions as colour specs. The zero
// value means "use the generic derivation".
type overridePatch struct {
	inlineCodeFg string
	inlineCodeBg string
	link         string
	image        string
	subduedIcon  string

	promptBadgeFg      string
	promptBadgeBg      string
	promptDotsFocused  string
	promptDotsBlurred  string
	shellBorderFocused string
	shellBorderBlurred string
	shellPrompt        string

	statusToastBg  string
	statusToastInk string
	warnFill       string
	yoloBody       string
	yoloInk        string
	toolName       string
	surfaceText    string

	questionBadgeInk string
	planBadgeInk     string
	h1Ink            string

	syntaxCommentPreproc   string
	syntaxKeywordReserved  string
	syntaxKeywordNamespace string
	syntaxKeywordType      string
	syntaxOperator         string
	syntaxNameTag          string
	syntaxNameAttribute    string
	syntaxNameClass        string
	syntaxLiteralString    string
	syntaxPunctuation      string
}

// skinnerThemeDef pairs a restrained graphite ramp with signal red; warnings,
// errors and successful operations still have separate semantic roles.
var skinnerThemeDef = themeDef{
	name:  DefaultThemeName,
	label: "Skinner",
	palette: map[string]string{
		"primary": "#ef4f56", "secondary": "#ffa29f", "accent": "#ffd0c7", "keyword": "#ff9a82",
		"fg_base": "#eeeae7", "fg_subtle": "#c3b9b6", "fg_more_subtle": "#a69a97", "fg_most_subtle": "#786d6d",
		"bg_base": "#0a090c", "bg_least_visible": "#121014", "bg_less_visible": "#19161a", "bg_most_visible": "#2b2128",
		"on_primary": "#10090b", "separator": "#423038",
		"destructive": "#ff6f76", "destructive_subtle": "#ff9ca2", "error": "#ff7886",
		"warning": "#f6c779", "warning_subtle": "#fbdc9e", "attention": "#f0a877", "busy": "#ef4f56",
		"info": "#b7bfe1", "info_more_subtle": "#c8cbe3", "info_most_subtle": "#848eac",
		"success": "#8cceaa", "success_more_subtle": "#b3e7c6", "success_most_subtle": "#81a992",
		"diff_insert_code_bg": "#16261f", "diff_insert_gutter_bg": "#1d3428",
		"diff_delete_code_bg": "#2d171e", "diff_delete_gutter_bg": "#421d28",
		"yolo": "#f6c779", "plan": "#b7bfe1", "plan_more_subtle": "#848eac",
		"button": "#ef4f56", "button_subtle": "#24191f", "button_inactive": "#2b2128", "button_hovered": "#43262e",
		"ansi_black": "#0a090c", "ansi_red": "#ef4f56", "ansi_green": "#8cceaa", "ansi_yellow": "#f6c779",
		"ansi_blue": "#a5b7e5", "ansi_magenta": "#d49aba", "ansi_cyan": "#abd2d5", "ansi_white": "#c3b9b6",
		"ansi_bright_black": "#786d6d", "ansi_bright_red": "#ff9ca2", "ansi_bright_green": "#b3e7c6", "ansi_bright_yellow": "#fbdc9e",
		"ansi_bright_blue": "#becdf2", "ansi_bright_magenta": "#eab5d0", "ansi_bright_cyan": "#c3e7e8", "ansi_bright_white": "#eeeae7",
	},
	patch: overridePatch{
		inlineCodeFg: "#ffd0c7", inlineCodeBg: "#2b2128", shellPrompt: "#f6c779",
		syntaxPunctuation: "#c3b9b6", syntaxOperator: "#c3b9b6", syntaxLiteralString: "#b3e7c6",
	},
}

var phosphorThemeDef = themeDef{
	name:  PhosphorThemeName,
	label: "Phosphor",
	palette: map[string]string{
		"primary":   "#00ff41",
		"secondary": "#7dffa6",
		"accent":    "#00d78f",
		"keyword":   "#c8ff4d",

		"fg_base":        "#00ff41",
		"fg_subtle":      "#00d447",
		"fg_more_subtle": "#00a838",
		"fg_most_subtle": "#008a30",

		"bg_base":          "#000000",
		"bg_most_visible":  "#24572f",
		"bg_less_visible":  "#183c22",
		"bg_least_visible": "#0e2415",

		"on_primary": "#001507",
		"separator":  "#183c22",

		"destructive":         "#ff5252",
		"destructive_subtle":  "#ff7a7a",
		"error":               "#d43d3d",
		"warning":             "#b8d43d",
		"warning_subtle":      "#d7f75b",
		"attention":           "#ff9f43",
		"busy":                "#c8ff4d",
		"info":                "#00d9c3",
		"info_more_subtle":    "#00b3a1",
		"info_most_subtle":    "#008f7f",
		"success":             "#00ff41",
		"success_more_subtle": "#00c443",
		"success_most_subtle": "#009637",

		"yolo":             "#c8ff4d",
		"plan":             "#4dffb8",
		"plan_more_subtle": "#0d332b",

		"button":          "#00ff41",
		"button_subtle":   "#183c22",
		"button_inactive": "#24572f",
		"button_hovered":  "#00d447",

		"ansi_black":          "#0e2415",
		"ansi_red":            "#ff5252",
		"ansi_green":          "#00d447",
		"ansi_yellow":         "#d7f75b",
		"ansi_blue":           "#00b8d9",
		"ansi_magenta":        "#b98cff",
		"ansi_cyan":           "#00e0c3",
		"ansi_white":          "#a8d9b8",
		"ansi_bright_black":   "#24572f",
		"ansi_bright_red":     "#ff7a7a",
		"ansi_bright_green":   "#00ff41",
		"ansi_bright_yellow":  "#eaff66",
		"ansi_bright_blue":    "#33cfff",
		"ansi_bright_magenta": "#d1a6ff",
		"ansi_bright_cyan":    "#66ffe0",
		"ansi_bright_white":   "#e6ffe6",
	},
	patch: overridePatch{
		inlineCodeFg:      "#c8ff8f",
		inlineCodeBg:      "#183c22",
		questionBadgeInk:  "#001507",
		planBadgeInk:      "#001507",
		h1Ink:             "#001507",
		syntaxPunctuation: "#00d447",
	},
}

var amberThemeDef = themeDef{
	name:  AmberThemeName,
	label: "Amber",
	palette: map[string]string{
		"primary":   "#ffb000",
		"secondary": "#ffd447",
		"accent":    "#fff0c2",
		"keyword":   "#ffc83d",

		"fg_base":        "#fff7e0",
		"fg_subtle":      "#e0cca0",
		"fg_more_subtle": "#9e895c",
		"fg_most_subtle": "#635435",

		"bg_base":          "#000000",
		"bg_most_visible":  "#2b210e",
		"bg_less_visible":  "#171106",
		"bg_least_visible": "#0c0903",

		"on_primary": "#000000",
		"separator":  "#2b210e",

		"destructive":         "#ff5e5b",
		"destructive_subtle":  "#ff8b88",
		"error":               "#ff4542",
		"warning":             "#ffd447",
		"warning_subtle":      "#ffe680",
		"attention":           "#ff9100",
		"busy":                "#ffb000",
		"info":                "#ffd447",
		"info_more_subtle":    "#ffe680",
		"info_most_subtle":    "#b88200",
		"success":             "#a3e635",
		"success_more_subtle": "#bef264",
		"success_most_subtle": "#65a30d",

		"diff_insert_fg": "#a3e635",
		"diff_delete_fg": "#ff5e5b",

		"yolo":             "#ffd447",
		"plan":             "#ffb000",
		"plan_more_subtle": "#9e6d00",

		"button":          "#ffb000",
		"button_subtle":   "#1f1709",
		"button_inactive": "#2b210e",
		"button_hovered":  "#3d2f14",

		"ansi_black":          "#000000",
		"ansi_red":            "#ff5e5b",
		"ansi_green":          "#a3e635",
		"ansi_yellow":         "#ffb000",
		"ansi_blue":           "#ffd447",
		"ansi_magenta":        "#ff9100",
		"ansi_cyan":           "#ffe680",
		"ansi_white":          "#e0cca0",
		"ansi_bright_black":   "#635435",
		"ansi_bright_red":     "#ff8b88",
		"ansi_bright_green":   "#bef264",
		"ansi_bright_yellow":  "#ffe680",
		"ansi_bright_blue":    "#fff0c2",
		"ansi_bright_magenta": "#ffc83d",
		"ansi_bright_cyan":    "#fff7e0",
		"ansi_bright_white":   "#ffffff",
	},
}

// Keep the default first in the picker and in completion.
var builtinThemeDefs = []themeDef{skinnerThemeDef, phosphorThemeDef, amberThemeDef}
