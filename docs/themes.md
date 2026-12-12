# Terminal palettes

Skinner ships three dark field-terminal palettes built for offensive-security operator sessions. The front-facing straw-hat skull marks the welcome panel and the input composer in all three; the surrounding chrome changes with the palette.

| Preset | Appearance |
| --- | --- |
| `skinner` (default) | Near-black graphite, bone text, and signal red |
| `phosphor` | Black with phosphor-green terminal chrome |
| `amber` | Black with warm amber terminal chrome |

## Terminal preview

![Skinner terminal on Windows showing the front-facing straw-hat skull and the default palette](../assets/skinner-terminal.png)

![Close-up of the small straw-hat skull and activity indicator above the composer](../assets/skinner-composer.png)

On shorter terminals, Skinner uses a smaller portrait so the quick-start commands stay visible. The mascot keeps its colors when the terminal palette changes. The small reusable vector logo is [`assets/mascot-front.svg`](../assets/mascot-front.svg).

## Selecting a theme

Open `/theme` or press `Ctrl+T`. Use `↑` and `↓` to preview, `Enter` to save, or `Esc` to restore the previous palette. `/theme <preset>` applies and saves a preset directly. The choice is stored as `[tui] active_theme` in `config.toml`, or in the file selected by `--config`.

```toml
[tui]
active_theme = "skinner"
motion = "auto"         # auto | reduced | off
transparent = false
```

At launch, set `SKINNER_THEME` to `skinner`, `phosphor`, or `amber` to override the saved preset. `dark` is still accepted as an alias for `skinner`.

```sh
# Unix: override the preset for this launch
SKINNER_THEME=phosphor skinner
```

```powershell
# Windows PowerShell: set the override for this shell
$env:SKINNER_THEME = 'phosphor'; skinner
```

Names are case-insensitive. Old built-in names map to one of the three presets (`oled-mono` → Skinner, `keanu` → Phosphor, `oled-amber` → Amber). Unknown saved names fall back to Skinner. Custom JSON themes and the palette editor are no longer loaded; any existing theme files are left untouched.

## How a switch propagates

The active palette supplies 40 semantic color roles and 16 ANSI colors. A switch repaints chat, syntax highlighting, diffs, tool cards, the composer, the sidebar, and modal dialogs. Errors, warnings, and successes use distinct colors and also keep their labels or glyphs. Reduced motion stops decorative activity animation without hiding the state. `transparent = true` lets the terminal show through the main canvas; raised panels still use palette colors.
