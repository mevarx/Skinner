package tui

import (
	"testing"
)

// defaultTokenTable pins the resolved field-terminal palette, including derived diff ink.
var defaultTokenTable = map[string]string{
	"primary":               "#ef4f56",
	"secondary":             "#ffa29f",
	"accent":                "#ffd0c7",
	"keyword":               "#ff9a82",
	"fg_base":               "#eeeae7",
	"fg_subtle":             "#c3b9b6",
	"fg_more_subtle":        "#a69a97",
	"fg_most_subtle":        "#786d6d",
	"bg_base":               "#0a090c",
	"bg_least_visible":      "#121014",
	"bg_less_visible":       "#19161a",
	"bg_most_visible":       "#2b2128",
	"on_primary":            "#10090b",
	"separator":             "#423038",
	"destructive":           "#ff6f76",
	"destructive_subtle":    "#ff9ca2",
	"error":                 "#ff7886",
	"warning":               "#f6c779",
	"warning_subtle":        "#fbdc9e",
	"attention":             "#f0a877",
	"busy":                  "#ef4f56",
	"info":                  "#b7bfe1",
	"info_more_subtle":      "#c8cbe3",
	"info_most_subtle":      "#848eac",
	"success":               "#8cceaa",
	"success_more_subtle":   "#b3e7c6",
	"success_most_subtle":   "#81a992",
	"diff_insert_fg":        "#8cceaa",
	"diff_insert_code_bg":   "#16261f",
	"diff_insert_gutter_bg": "#1d3428",
	"diff_delete_fg":        "#ff6f76",
	"diff_delete_code_bg":   "#2d171e",
	"diff_delete_gutter_bg": "#421d28",
	"yolo":                  "#f6c779",
	"plan":                  "#b7bfe1",
	"plan_more_subtle":      "#848eac",
	"button":                "#ef4f56",
	"button_subtle":         "#24191f",
	"button_inactive":       "#2b2128",
	"button_hovered":        "#43262e",
	"ansi_black":            "#0a090c",
	"ansi_red":              "#ef4f56",
	"ansi_green":            "#8cceaa",
	"ansi_yellow":           "#f6c779",
	"ansi_blue":             "#a5b7e5",
	"ansi_magenta":          "#d49aba",
	"ansi_cyan":             "#abd2d5",
	"ansi_white":            "#c3b9b6",
	"ansi_bright_black":     "#786d6d",
	"ansi_bright_red":       "#ff9ca2",
	"ansi_bright_green":     "#b3e7c6",
	"ansi_bright_yellow":    "#fbdc9e",
	"ansi_bright_blue":      "#becdf2",
	"ansi_bright_magenta":   "#eab5d0",
	"ansi_bright_cyan":      "#c3e7e8",
	"ansi_bright_white":     "#eeeae7",
}

func TestTokenVocabularyHasFortyRolesAndSixteenANSISlots(t *testing.T) {
	if len(tokenSpecs) != 56 {
		t.Fatalf("token vocabulary has %d entries, want 56 (40 roles + 16 ANSI)", len(tokenSpecs))
	}
	seen := make(map[string]bool, len(tokenSpecs))
	for _, s := range tokenSpecs {
		if seen[s.name] {
			t.Errorf("duplicate token %q", s.name)
		}
		seen[s.name] = true
	}
	for i, name := range ansiTokenNames {
		if !seen[name] {
			t.Errorf("ANSI slot %d %q missing from the vocabulary", i, name)
		}
	}
}

func TestDefaultThemeTokenTableIsHexExact(t *testing.T) {
	th, ok := builtinTheme(DefaultThemeName)
	if !ok {
		t.Fatalf("default theme %q is not registered", DefaultThemeName)
	}
	for name, want := range defaultTokenTable {
		if got := th.Tokens.Hex(name); got != want {
			t.Errorf("token %-24s = %s, want %s", name, got, want)
		}
	}
	// Every vocabulary token must be covered by the table: a missing row would
	// silently skip the exact-value check above.
	for _, s := range tokenSpecs {
		if _, ok := defaultTokenTable[s.name]; !ok {
			t.Errorf("token %q has no expected value in the default table", s.name)
		}
	}
	if missing := th.Tokens.missingTokens(); len(missing) != 0 {
		t.Errorf("default theme leaves tokens unset: %v", missing)
	}
}

func TestDefaultThemeOverridesResolvePaletteNames(t *testing.T) {
	th, _ := builtinTheme(DefaultThemeName)
	checks := map[string]string{
		"inline code ink":     hexOf(th.Overrides.InlineCodeFg),
		"inline code fill":    hexOf(th.Overrides.InlineCodeBg),
		"link":                hexOf(th.Overrides.Link),
		"image":               hexOf(th.Overrides.Image),
		"subdued icon":        hexOf(th.Overrides.SubduedIcon),
		"prompt badge ink":    hexOf(th.Overrides.PromptBadgeFg),
		"prompt badge fill":   hexOf(th.Overrides.PromptBadgeBg),
		"prompt dots":         hexOf(th.Overrides.PromptDotsFocused),
		"prompt dots blur":    hexOf(th.Overrides.PromptDotsBlurred),
		"shell border":        hexOf(th.Overrides.ShellBorderFocused),
		"shell border blur":   hexOf(th.Overrides.ShellBorderBlurred),
		"shell prompt":        hexOf(th.Overrides.ShellPrompt),
		"syntax preproc":      hexOf(th.Overrides.Syntax.CommentPreproc),
		"syntax keyword res":  hexOf(th.Overrides.Syntax.KeywordReserved),
		"syntax keyword type": hexOf(th.Overrides.Syntax.KeywordType),
		"syntax operator":     hexOf(th.Overrides.Syntax.Operator),
		"syntax name tag":     hexOf(th.Overrides.Syntax.NameTag),
		"syntax name attr":    hexOf(th.Overrides.Syntax.NameAttribute),
		"syntax name class":   hexOf(th.Overrides.Syntax.NameClass),
		"syntax string":       hexOf(th.Overrides.Syntax.LiteralString),
	}
	want := map[string]string{
		"inline code ink":     "#ffd0c7",
		"inline code fill":    "#2b2128",
		"link":                "#b7bfe1",
		"image":               "#ffd0c7",
		"subdued icon":        "#786d6d",
		"prompt badge ink":    "#10090b",
		"prompt badge fill":   "#ef4f56",
		"prompt dots":         "#ef4f56",
		"prompt dots blur":    "#2b2128",
		"shell border":        "#ef4f56",
		"shell border blur":   "#2b2128",
		"shell prompt":        "#f6c779",
		"syntax preproc":      "#ffd0c7",
		"syntax keyword res":  "#ff9a82",
		"syntax keyword type": "#c8cbe3",
		"syntax operator":     "#c3b9b6",
		"syntax name tag":     "#ffa29f",
		"syntax name attr":    "#c8cbe3",
		"syntax name class":   "#ef4f56",
		"syntax string":       "#b3e7c6",
	}
	for name, got := range checks {
		if got != want[name] {
			t.Errorf("%s = %s, want %s", name, got, want[name])
		}
	}
}

func TestBuiltinThemesLoadAndDefineEveryToken(t *testing.T) {
	want := []struct {
		name    string
		label   string
		light   bool
		primary string
		bgBase  string
	}{
		{"skinner", "Skinner", false, "#ef4f56", "#0a090c"},
		{"phosphor", "Phosphor", false, "#00ff41", "#000000"},
		{"amber", "Amber", false, "#ffb000", "#000000"},
	}
	if len(builtinThemeDefs) != len(want) {
		t.Fatalf("built-in theme count = %d, want %d", len(builtinThemeDefs), len(want))
	}
	for i, w := range want {
		def := builtinThemeDefs[i]
		if def.name != w.name {
			t.Errorf("built-in %d = %q, want %q", i, def.name, w.name)
		}
		th, ok := builtinTheme(w.name)
		if !ok {
			t.Fatalf("theme %q not found", w.name)
		}
		if th.Label != w.label {
			t.Errorf("%s label = %q, want %q", w.name, th.Label, w.label)
		}
		if th.Light != w.light {
			t.Errorf("%s light = %v, want %v", w.name, th.Light, w.light)
		}
		if got := th.Tokens.Hex("primary"); got != w.primary {
			t.Errorf("%s primary = %s, want %s", w.name, got, w.primary)
		}
		if got := th.Tokens.Hex("bg_base"); got != w.bgBase {
			t.Errorf("%s bg_base = %s, want %s", w.name, got, w.bgBase)
		}
		if missing := th.Tokens.missingTokens(); len(missing) != 0 {
			t.Errorf("%s leaves tokens unset: %v", w.name, missing)
		}
		for _, token := range []string{"diff_insert_code_bg", "diff_insert_gutter_bg", "diff_delete_code_bg", "diff_delete_gutter_bg"} {
			if th.Tokens.Hex(token) == "" {
				t.Errorf("%s has no %s", w.name, token)
			}
		}
	}
}

func TestBuiltinSpotTokensMatchVisualSpec(t *testing.T) {
	cases := []struct {
		theme string
		token string
		want  string
	}{
		{"skinner", "secondary", "#ffa29f"},
		{"skinner", "separator", "#423038"},
		{"phosphor", "keyword", "#c8ff4d"},
		{"phosphor", "separator", "#183c22"},
		{"phosphor", "ansi_black", "#0e2415"},
		{"amber", "accent", "#fff0c2"},
		{"amber", "fg_base", "#fff7e0"},
	}
	for _, tc := range cases {
		th, ok := builtinTheme(tc.theme)
		if !ok {
			t.Fatalf("theme %q not found", tc.theme)
		}
		if got := th.Tokens.Hex(tc.token); got != tc.want {
			t.Errorf("%s %s = %s, want %s", tc.theme, tc.token, got, tc.want)
		}
	}
}

func TestThemeNameMatchingIsCaseInsensitiveWithAlias(t *testing.T) {
	for _, name := range []string{"oled-mono", "OLED-Mono", " OLED-MONO ", "skinner-dark", "skinner", "charm"} {
		th, err := ResolveTheme(name)
		if err != nil {
			t.Fatalf("ResolveTheme(%q): %v", name, err)
		}
		if th.Name != DefaultThemeName {
			t.Errorf("ResolveTheme(%q) = %q, want %q", name, th.Name, DefaultThemeName)
		}
	}
	if _, err := ResolveTheme("no-such-theme"); err == nil {
		t.Fatal("unknown theme resolved without an error")
	}
}

func TestThemeCatalogListsBuiltinsInOrder(t *testing.T) {
	catalog := ThemeCatalog()
	if len(catalog) < len(builtinThemeDefs) {
		t.Fatalf("catalog has %d entries, want at least %d", len(catalog), len(builtinThemeDefs))
	}
	for i, def := range builtinThemeDefs {
		if catalog[i].Name != def.name || catalog[i].Label != def.label || catalog[i].Light != def.light {
			t.Errorf("catalog[%d] = %+v, want %s/%s/light=%v", i, catalog[i], def.name, def.label, def.light)
		}
	}
}

func TestColorSpecAcceptsEveryThemeSpelling(t *testing.T) {
	cases := map[string]string{
		"#6B50FF":   "#6b50ff",
		"#abc":      "#aabbcc",
		"#ABCD":     "#aabbcc", // alpha is flattened
		"#11223344": "#112233",
		"Charple":   "#6b50ff",
		"  smoke ":  "#bfbcc8",
		"9":         "", // ANSI index: no hex form, but must parse
		"255":       "",
	}
	for spec, want := range cases {
		c, err := parseColorSpec(spec)
		if err != nil {
			t.Fatalf("parseColorSpec(%q): %v", spec, err)
		}
		if want != "" && hexOf(c) != want {
			t.Errorf("parseColorSpec(%q) = %s, want %s", spec, hexOf(c), want)
		}
	}
	for _, bad := range []string{"", "#12", "#gggggg", "#12345", "300", "-1", "NoSuchColour"} {
		if _, err := parseColorSpec(bad); err == nil {
			t.Errorf("parseColorSpec(%q) accepted a malformed colour", bad)
		}
	}
}

func TestDialogStylesFollowThemeRebuild(t *testing.T) {
	restoreTheme(t)
	if _, err := ActivateTheme(PhosphorThemeName); err != nil {
		t.Fatalf("activate phosphor theme: %v", err)
	}
	if got := hexOf(colorBg); got != "#000000" {
		t.Fatalf("colorBg after switch = %s, want phosphor bg_base", got)
	}
	if got := hexOf(statusBarStyle.GetBackground()); got != "#0e2415" {
		t.Errorf("status bar background = %s, want phosphor bg_least_visible", got)
	}
	if got := hexOf(inputBoxStyle.GetBorderTopForeground()); got != "#00ff41" {
		t.Errorf("focused input border = %s, want phosphor primary", got)
	}
	if got := hexOf(shimmerTierStyles[0].GetForeground()); got != "#008a30" {
		t.Errorf("shimmer dim tier = %s, want phosphor fg_most_subtle", got)
	}
	if got := hexOf(shimmerTierStyles[2].GetForeground()); got != "#00d78f" {
		t.Errorf("shimmer bright tier = %s, want phosphor accent", got)
	}
	// And back: the default must be exactly the authored default again.
	if _, err := ActivateTheme(DefaultThemeName); err != nil {
		t.Fatalf("activate default theme: %v", err)
	}
	if got := hexOf(colorBg); got != "#0a090c" {
		t.Errorf("colorBg restored = %s, want default bg_base", got)
	}
}

// restoreTheme re-installs the default theme after a test that switches it.
func restoreTheme(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if _, err := ActivateTheme(DefaultThemeName); err != nil {
			t.Errorf("restore default theme: %v", err)
		}
	})
}

func TestFieldTerminalColorRolesRemainLegible(t *testing.T) {
	for _, def := range builtinThemeDefs {
		theme := buildTheme(def)
		p := theme.Tokens
		for label, ratio := range map[string]float64{
			"body":    contrastRatio(p.FgBase, p.BgBase),
			"prompt":  contrastRatio(p.Primary, p.BgLessVisible),
			"error":   contrastRatio(p.Error, p.BgBase),
			"warning": contrastRatio(p.Warning, p.BgBase),
		} {
			if ratio < 4.5 {
				t.Errorf("%s %s contrast = %.2f, want 4.5 or better", theme.Name, label, ratio)
			}
		}
		if p.Hex("warning") == p.Hex("error") || p.Hex("success") == p.Hex("error") {
			t.Errorf("%s collapses distinct status colors", theme.Name)
		}
	}
}
