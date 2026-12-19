# Arch Linux & Omarchy Setup

Skinner builds as a static Go binary (`CGO_ENABLED=0`, pure-Go SQLite), so it runs natively on Arch Linux and Arch-based setups including **Omarchy**, EndeavourOS, CachyOS, and BlackArch (`x86_64` and `aarch64`).

## Install

### Option 1: Local Arch package (`makepkg`)

```sh
cd packaging/arch
makepkg -si
skinner --version
```

> Before publishing to AUR, replace `sha256sums=('SKIP')` in `packaging/arch/PKGBUILD` with the output of `updpkgsums`.

### Option 2: `go install`

```sh
sudo pacman -S --needed go git bash
go install ./cmd/skinner
skinner --version
```

Ensure `$(go env GOPATH)/bin` is on your `PATH`.

## Recommended Packages for Omarchy / Arch

```sh
sudo pacman -S --needed \
  bash git \
  bubblewrap \
  wl-clipboard \
  podman
```

- **`wl-clipboard`**: When `WAYLAND_DISPLAY` is set (Hyprland/Omarchy), Skinner mirrors `c`/`y` transcript copies to `wl-copy` in addition to OSC 52, so copying works even in terminals with OSC 52 disabled or capped.
- **`bubblewrap`**: Enables restricted worker execution (`/usr/bin/bwrap`) with `worker_execution = "restricted"` in `[tools]`.
- **`podman` (or `docker`)**: Enables rootless disposable container sandboxing (`skinner sandbox plan|run`, `sandbox_exec`). No images are pulled automatically.
- **Optional:** `gopls` (Go semantic tools) and `ollama` (local models).

## XDG Directories

Skinner follows XDG base directories natively on Linux:

| Purpose | Path |
| --- | --- |
| Config | `$XDG_CONFIG_HOME/skinner/config.toml` (`~/.config/skinner/config.toml`) |
| Sessions | `$XDG_DATA_HOME/skinner/sessions/` (`~/.local/share/skinner/sessions/`) |
| Logs | `$XDG_DATA_HOME/skinner/logs/skinner.log` (`~/.local/share/skinner/logs/skinner.log`) |

## Hyprland / Omarchy Integration

Add a dedicated floating or tiled launch binding to `~/.config/hypr/bindings.conf` (or `hyprland.conf`):

```ini
bind = SUPER SHIFT, S, exec, $terminal -e skinner
```

### Terminal Tips (Ghostty, Alacritty, Foot, Kitty)

- **Themes:** Run `/theme` (`Ctrl+T`) to switch between `skinner`, `phosphor`, and `amber`, or launch with `SKINNER_THEME=phosphor skinner`.
- **Transparent background:** Set `transparent = true` under `[tui]` in `config.toml` to inherit your Omarchy terminal background.
- **Reduced motion:** Set `SKINNER_REDUCED_MOTION=1` or `motion = "reduced"` under `[tui]` if you prefer static indicators.

## Rootless Sandbox Check

```sh
skinner sandbox check
```

If using Podman on Arch with `skinner sandbox`, ensure your image is already present locally (for example, `podman pull python:3.12-slim`) and configure:

```toml
[sandbox]
backend = "podman"
image = "python:3.12-slim"
```
