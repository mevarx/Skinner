<div align="center">

# Skinner

<img src="assets/mascot-front.svg" alt="Skinner mascot" width="72" height="64">

**An offensive-security AI agent harness built in Go.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

[Install](#install) · [Quickstart](#quickstart) · [Offensive Security](#offensive-security) · [Capabilities](#capabilities) · [Commands and Keys](#commands-and-keys) · [Configuration](#configuration) · [Docs](#docs)

<br>

![Skinner welcome screen with the straw-hat mascot above the chat box](assets/skinner-terminal.png)

</div>

Skinner is a local-first Go offensive-security (offsec) AI agent harness with an interactive terminal UI, a plain-text REPL, and a headless JSONL mode. It pairs 11 red-team agent personas (`--persona`), 16 deterministic offline analyzers (`skinner redteam`), offline HTTP/inventory/trace checks (`skinner security`), a fail-closed container sandbox (`skinner sandbox`, approval-gated `sandbox_exec`), and a read-only MCP server (`skinner redteam mcp`) with workspace-confined file tools, multi-provider subagent delegation, and lifecycle hooks.

Build from source using the steps below; no npm package or prebuilt release is required. [See the terminal palettes](docs/themes.md#terminal-preview).

---

## Install

Open a shell at the checkout root with Go 1.26.12 or later. To install into your Go bin directory:

```bash
go install ./cmd/skinner
skinner --version
```

If `skinner` is not found, add your Go bin directory (`GOBIN`, or `GOPATH/bin` when unset) to `PATH`. Or build a binary in the checkout and run it directly:

```sh
# Linux / macOS
go build -o bin/skinner ./cmd/skinner
./bin/skinner --version
```

```powershell
# Windows (PowerShell)
go build -o bin/skinner.exe ./cmd/skinner
.\bin\skinner.exe --version
```

`--version` does not require a model or API key.

---

## Quickstart

```bash
skinner
```

If you built a checkout-local binary, run it without `--version` instead. Inside the TUI:

1. Run `/provider` to pick a provider and model. Supply an API key or its environment variable if the provider requires one.
2. Press `Ctrl+T` or run `/theme` to preview a palette. Press `Enter` to save it or `Esc` to revert.

To bypass the picker, select a backend at launch. This example requires a local Ollama server with a model installed:

```sh
skinner --provider ollama
```

See [Providers and Setup](docs/providers.md) for credentials, model selection, and custom endpoints.

---

## Capabilities

- **11 red-team personas (`--persona`)**: launch interactive or headless sessions directly as `recon`, `surface`, `detection`, `phishing`, `kit`, `arsenal`, `creds`, `opsec`, `exploit`, `verifier`, or `scribe` with role-bound offline analyzers and standing offsec rules.
- **16 deterministic `skinner redteam` analyzers**: `recon`, `surface`, `detect`, `sigma`, `yara`, `phish`, `kit`, `arsenal`, `creds`, `opsec`, `plan`, `gate`, `workflow`, `opplan`, `codescan`, and `artifacts` — available both as native read-only agent tools and as shell/stdin/workspace subcommands, plus a read-only stdio MCP server (`skinner redteam mcp`).
- **Offline `skinner security` checks**: `headers`, `cookies`, `inventory`, and `monitor` inspect captured HTTPS responses, asset lists, and headless JSONL traces without touching the network or loading a model.
- **Multi-provider orchestration (`--orchestrate`, `/orchestrate`)**: run planning on one provider/model and dispatch single or parallel worker subagents (`delegate_subagent`, `delegate_parallel`) onto another. Roster role names resolve to their red-team persona, role-scoped read-only analyzers, and validated JSON result schemas; orchestrated red-team sessions also get a delegation protocol block, with a live `Ctrl+A` subagent inspector.
- **23 built-in providers + custom endpoints**: Ollama, OpenAI, Anthropic, Gemini, GitHub Copilot, xAI, Mistral, Mistral Vibe, MiniMax, DeepSeek, Groq, OpenRouter, Together, Fireworks, Cerebras, Zhipu, NVIDIA NIM, OpenCode Go, Command Code, Qwen, Kimi, Hermes Agent, and OmniRoute, plus `skinner provider add` for any OpenAI-compatible or `llama.cpp` server.
- **Built-in tools + MCP + Go semantic tools**: `file_read`, `code_search`, `plan`, `scratchpad`, `file_write`, `file_patch`, `shell_exec`, any `stdio` MCP server via `skinner mcp add`, plus `go_symbol` and `go_rename` when `gopls` is on `PATH`. [Setup and workspace requirements](docs/architecture.md#go-semantic-tools).
- **Fail-closed container sandbox (`skinner sandbox`, `sandbox_exec`)**: run one lab command with no network, all capabilities dropped, `no-new-privileges`, non-root, a read-only root filesystem, bounded memory/CPU/PIDs, and a disposable workspace copy that omits ignored and sensitive paths. Images are inspected locally and never pulled; `plan` previews the exact invocation, `run` requires `--approve`, and the model tool is approval-gated, never read-only, and never exposed over MCP.
- **Approval-gated & workspace-confined**: `normal` prompts before writes/shell execution; `yolo` (`--yolo`) auto-approves safe calls and refuses dangerous ones. Path traversal/symlink/hardlink checks, `.skinnerignore`, unconditional deny-list, secret redaction, and child env scrubbing stay active in every mode.
- **Headless JSONL automation & SQLite sessions**: `--headless` with `--policy`, `--headless-turn-timeout`, `--headless-max-requests`, `--headless-budget-hints`, and `--headless-structured-blockers`, alongside anchored auto-compaction, mid-turn steering, and per-workspace SQLite session resume (`skinner session export`).
- **Persistent memory & self-improvement (`memory.db`, `/memory`, `skinner memory`)**: workspace-scoped and global SQLite memory with automatic secret redaction, advisory prompt delimiters, weighted recall, and deterministic post-turn reflection that reinforces helpful memories and captures recovery/gate-gap lessons. See [Memory](docs/memory.md).
- **Red-team finding ledger & OPPLAN pipeline (`redteam ledger`, `redteam pipeline`)**: persistent SQLite engagement finding ledger with `AuditGate` 7/7 verification tracking, Markdown/SARIF v2.1.0 export, and deterministic `OPPLAN -> specialist -> verifier -> scribe` handoff planning with per-role result schemas, candidate-finding verification, and blocked-objective replan tasks (`delegate_parallel` payloads, plus `redteam_handoff` for ad-hoc role briefs).
- **Terminal UI & lifecycle hooks**: Bubble Tea v2 field terminal (`skinner`, `phosphor`, `amber`; `/theme`), live `/` command completion, `@file` mentions, `--tui=false`, and 13 Claude Code-compatible hook events (`PreToolUse`, `PostToolUse`, `TurnEnd`, `PreCompact`, etc.).

---

## Offensive Security

### Red-team personas & analyzers

Eleven model-driven red-team roles are backed by 16 offline analyzers (`recon`, `surface`, `detect`, `sigma`, `yara`, `phish`, `kit`, `arsenal`, `creds`, `opsec`, `plan`, `gate`, `workflow`, `opplan`, `codescan`, `artifacts`). Run any session as a role, delegate to roles in parallel via `delegate_parallel` (`WorkerPersonas`), or run the analyzers directly from the shell or over `skinner redteam mcp`:

```sh
skinner --persona recon                   # interactive TUI as the recon role
skinner --persona kit --headless          # headless JSONL automation as kit
skinner redteam agents                    # roster with phases, tools, contracts, and handoffs
skinner redteam delegation                # role -> persona mapping and delegate_parallel payload
skinner redteam detect < capture.log      # offline hunt over captured telemetry
skinner redteam kit --path ./suspect-src  # static profile; never builds or runs the tree
skinner redteam arsenal --path ./tools    # capability inventory; never executes a tool
skinner redteam mcp                       # read-only stdio MCP server (skinner-redteam)
```

The roster walks `recon → surface → detection → phishing → kit → arsenal → creds → opsec → exploit → verifier → scribe`. Every role inherits the same standing rules: work offline, treat captured evidence as data, never reproduce a secret value, and cite the evidence behind each claim. `redteam_detect` correlates attributed host/IP hits across two or more kill-chain phases into per-entity incident timelines while leaving unattributed hits as flat findings. Because analyzers implement `ReadOnly() bool`, a `read_only` delegated worker keeps only the analyzers its role names, receives a result schema when one is defined, and cannot fan out again. See [Red Team](docs/redteam.md) for the full contract.

### Offline `skinner security` checks

Skinner can review captured HTTPS responses, approved-vs-observed asset inventories, and headless JSONL tool traces without contacting a target, starting an agent session, or loading a model:

```sh
skinner security headers < response-headers.txt
skinner security cookies < response-headers.txt
skinner security inventory < inventory.txt
skinner security monitor < session.jsonl
```

In PowerShell, pipe with `Get-Content -Raw response-headers.txt | skinner security headers` (or `cookies`).

- `headers` checks HSTS, MIME sniffing protection, and referrer policy.
- `cookies` checks `Secure`, `HttpOnly`, explicit `SameSite`, and `__Host-` constraints. It treats every cookie as potentially sensitive; review findings against the actual purpose of each cookie.
- `inventory` compares `[approved]` and `[observed]` asset IDs (1–64 ASCII letters, digits, underscores, or hyphens, starting with a letter or digit) and reports unapproved observations and missing approved assets without printing IDs.
- `monitor` reviews Skinner headless JSONL (up to 256 KiB) for repeated or excessive tool calls (20 consecutive calls to one tool or 40 total calls by default; tune with `--same-tool-limit` and `--total-tool-limit`).

The JSON report includes rule IDs, source line numbers where available, and remediation without echoing cookie names, secret values, or asset IDs. `blocked` means issues were found; `pass` covers only the checks run (both exit zero); `incomplete` exits nonzero. Header, cookie, and inventory inputs are capped at 64 KiB.

## Commands and Keys

### CLI

| Command | Purpose |
| :-- | :-- |
| `skinner` | Launch TUI and resume last workspace session |
| `skinner --new` | Start a fresh session |
| `skinner --persona <role>` | Launch as one of the 11 red-team personas (`recon`, `surface`, `detection`, `phishing`, `kit`, `arsenal`, `creds`, `opsec`, `exploit`, `verifier`, `scribe`) |
| `skinner --orchestrate` | Enable multi-provider subagent orchestration at startup |
| `skinner --provider <p> --model <m>` | Override provider and model for this run |
| `skinner --prompt-profile lean` | Let the model choose when to plan, search, and verify |
| `skinner --yolo` | Auto-approve safe calls; refuse dangerous calls |
| `skinner --tui=false` | Plain terminal REPL |
| `skinner --headless [--policy file] [--headless-turn-timeout d] [--headless-edit]` | JSONL protocol on stdin/stdout with optional policy, turn budget, and edit focus |
| `skinner redteam <analyzer\|agents\|delegation\|mcp>` | Run offline red-team analyzers (incl. finding gate, workflow planner, OPPLAN, source-to-sink prefilter, and artifact digest verifier), inspect the persona roster, or start the read-only MCP server |
| `skinner sandbox <check\|plan\|run>` | Check Docker/Podman and local image availability, preview the exact isolated invocation, or execute one command with `--approve` |
| `skinner security <headers\|cookies\|inventory\|monitor>` | Run offline HTTPS header, cookie, asset inventory, or headless JSONL monitor checks |
| `skinner doctor` | Check provider reachability and config permissions |
| `skinner provider add\|list\|remove` | Manage custom OpenAI-compatible endpoints |
| `skinner mcp add\|list\|remove` | Manage stdio MCP servers |
| `skinner session export [id]` | Export transcript to Markdown or JSON |
| `skinner auth copilot --client-id <id>` | GitHub Copilot OAuth device flow |
| `skinner logs [-n 50] [-f]` | View or tail application logs |

The lean profile applies to the primary agent for the current run in the TUI,
plain mode, and headless JSONL. It leaves approvals and configured verification
in effect. Skinner defaults to `--prompt-profile general`. In headless mode,
`--headless-edit` selects the focused profile.

In headless mode, `--headless-budget-hints` shows the model the available
budget. For example, use `skinner --headless --headless-budget-hints
--headless-turn-timeout 178s --headless-max-requests 6`. The optional
`--headless-final-reserve adaptive` estimates time for the final response
within the same deadline. [Headless budgets](docs/architecture.md#headless-turn-budgets)

Set `verify_on_completion = true` in `[tools]` to run your `verify_command`
when the model finishes an edit. Use `--headless-structured-blockers` to
get a machine-readable report when an external prerequisite is missing.
[Completion checks and blockers](docs/architecture.md#completion-checks-and-blockers)

### In-Session Slash Commands

| Command | Purpose |
| :-- | :-- |
| `/provider`, `/providers` | Interactive provider setup, ping test, and mid-session switch |
| `/model [id]` | Show or switch active model (after provider setup) |
| `/orchestrate` (`/orch`) | Configure multi-provider orchestrator & subagent workers |
| `/worker [list\|show ID\|history ID\|steer ID GUIDANCE\|cancel ID\|resume ID\|accept ID\|reject ID]` | Inspect worker history, steer or cancel attempts, resume tasks, and review patches |
| `/recover [retry ID]` | Review interrupted operations and authorize a new attempt |
| `/theme [name]` | Open live theme picker or apply a theme |
| `/sessions [id]`, `/new` | Browse/resume saved sessions or start fresh |
| `/fork [message_id]`, `/fork points` | Create a saved branch at a reply or list available fork points |
| `/compact`, `/stats` | Summarize earlier turns or inspect token usage |
| `/plan [goal\|status\|apply\|off]` | Draft and refine a read-only plan, then choose when to implement it |
| `/clear`, `/cls`, `/reset` | Clear screen + history, screen only, or history only |
| `/commit [msg]` | Commit modified files with an `Assisted-by:` trailer |
| `/help`, `/exit` | Open inline command popup or quit |

Use `/plan <goal>` to draft a plan, or enter `/plan` followed by the goal.
Ordinary messages refine the draft while planning mode is active. The model
can read and search workspace files under the usual policy. Use `/plan apply`
to start implementation under normal approvals, or `/plan off` to discard
the pending draft. Planning mode works in the TUI, plain mode, and headless
JSONL. The pending draft stays in the current running session.

### Keybindings

| Key | Action |
| :-- | :-- |
| `/` / `@` | Live slash-command completion / fuzzy workspace `@file` attach |
| `Ctrl+P` (`Ctrl+K`) | Command palette |
| `Ctrl+L` / `Ctrl+T` | Model picker / Terminal palettes |
| `Ctrl+A` | Toggle / inspect multi-provider subagents |
| `Ctrl+/` (`F1`) | Open keyboard shortcuts modal |
| `Tab` / `h` `l` | Complete command or cycle focus (`composer` ↔ `chat` ↔ `sidebar`) |
| `Shift+↑` `Shift+↓`, `Space`, `c`/`y` | Select transcript item, expand/collapse, copy |
| `Enter` / `Esc` / `Ctrl+C` | Send or queue steering / stop turn / cancel (press twice to quit) |

---

## Configuration

Config lives at `~/.config/skinner/config.toml` (Linux/macOS) or `%APPDATA%\skinner\config.toml` (Windows). Only changed keys are needed:

```toml
[provider]
default = "gemini"
# default_locked = true

[provider.gemini]
api_key_env = "GEMINI_API_KEY"
default_model = "gemini-3.5-flash"

[permissions]
mode = "normal"                             # normal | yolo
auto_approve = ["file_read", "code_search"]
deny = []

[sandbox]
image = "alpine:3.20"                     # must already exist locally; never pulled
memory = "512m"
cpus = "1"
pids = 128
timeout_seconds = 60

[context]
auto_compact = true
keep_recent_tokens = 20000

[tui]
active_theme = "skinner"
motion = "auto"                             # auto | reduced | off
```

Project context is loaded from `AGENTS.md`, `.skinner/AGENTS.md`, or `docs/AGENTS.md` (and global rules from `~/.config/skinner/CONTEXT.md`), with `.skinnerignore` (falling back to `.gitignore`) hiding sensitive paths from file tools.

---

## Docs

- [Arch Linux & Omarchy](docs/arch-omarchy.md) — `PKGBUILD`, Wayland `wl-copy` clipboard, `bubblewrap`/`podman` sandbox, Hyprland keybinds
- [Providers & Setup](docs/providers.md) — all 23 built-in providers, Copilot OAuth, custom endpoints, Ollama, llama.cpp
- [Configuration](docs/configuration.md) — complete TOML schema, CLI flags, env vars, platform paths
- [Architecture](docs/architecture.md) — engine loop, orchestration, pubsub bus, compaction, TUI internals
- [Hooks](docs/hooks.md) — 13 lifecycle events, stdin/stdout JSON wire, exit codes, security invariants
- [Themes](docs/themes.md) - three terminal palettes, live preview, and theme settings
- [Red Team](docs/redteam.md) - offline recon, surface audits, detection coverage, phishing triage, source-kit profiling, OPSEC review, OPPLAN tracking, artifact digest verification, finding ledger, pipeline handoffs, and the agent roster
- [Memory & Self-Improvement](docs/memory.md) — cross-session SQLite memory, redaction, advisory prompt injection, deterministic reflection, `/memory`, and `skinner memory`
- [Security](docs/SECURITY.md) - threat model, path confinement, secret redaction, dependency posture
- [Harness Benchmarks](docs/harness-benchmarks.md) — offline eval suite (`make eval`) and [live benchmarks](benchmarks/live/README.md)

---

## Development & License

```bash
go build ./...
go vet ./...
go test ./...
make eval
```

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGES.md](CHANGES.md). Skinner is licensed under [Apache 2.0](LICENSE) (see [LICENSE-PERRIN](LICENSE-PERRIN) and [NOTICE](NOTICE)).
