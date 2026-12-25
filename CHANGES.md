# Skinner Changelog

## v0.3.2

Expands the offline red-team analyzers, adds role-scoped delegation with machine-checkable result schemas and handoff planning, and fixes edge cases in `pipeline`, `handoff`, and Go AST `codescan`.

### Highlights

- **Role Contracts, Result Schemas & Scoped Delegation**: Enriches every red-team roster role with inputs, outputs, acceptance criteria, and JSON result schemas. Delegated roster roles now receive only their bound red-team analyzer tools (while generic read-only tools stay available, and `redteam_handoff` stays on the root orchestrator only), and orchestrated red-team sessions receive a role-aware delegation protocol block.
- **Handoff Planner & Pipeline Feedback (`redteam_handoff`, `redteam_pipeline`)**: Adds the read-only `redteam_handoff` tool (native and MCP) to package role-bound delegation payloads and validates `mode` before populating payloads. Enriches `redteam_pipeline` with `result_schema`, candidate ledger verification tasks, and bounded replan tasks for blocked objectives. Routes `redteam_plan` techniques to roster roles with phase defaults and technique-specific overrides.
- **Expanded Analyzer Coverage**: Validates CVSS 4.0 vectors alongside 3.0/3.1 in `redteam_gate`, scopes `codescan` source attribution to functions/blocks (including separate Go `*ast.FuncLit` closure scopes), verifies explicit zero artifact sizes and rejects negative sizes in `redteam_artifacts`, refuses symlinks and reports caps in `redteam_kit` and `redteam_pipeline`, and broadens `recon`, `surface`, `creds`, and `plan` coverage.
- **README Banner**: Refreshes `assets/skinner-terminal.png` for the full-width `v0.3.1` TUI layout.

## v0.3.1

Brings the Perrin v0.9.5 TUI workflow and rendering improvements to Skinner while keeping Skinner's own themes, straw-hat skull companion, and field-terminal branding.

### Highlights

- **Collapsible Exploration Groups (`Space` in chat)**: Consecutive settled read-only discovery results (`file_read`, `code_search`, `memory_search`, `skill_view`) collapse into a single summary header (`▸ N explorations · ...  Space to expand`) that toggles with `Space`. Diff-bearing and non-settled results stay individual, and chat navigation skips collapsed children.
- **Full-Width Transcript & `Ctrl+B` Workspace Sidebar**: Skinner now opens with a full-width transcript. Press `Ctrl+B` in terminals ≥120×30 to toggle the workspace sidebar, which now prioritizes workspace, git changes (nested-workspace safe with `-- .`, sanitized paths, 5s timeout), plan, and workers above diagnostics.
- **Approval Dialog & Command Palette Redesign**: Approval modals organize content into `ACTION`, `SCOPE`, `SESSION GRANTS`, and `DETAILS` sections with explicit scope explanations and hotkeyed decision buttons (`› Approve once [y]`, `Deny [n]`). The command palette labels what `Enter` will do (`Runs immediately`, `Opens theme picker`, `Opens session picker`, `Opens provider setup`, `Stages at prompt · Usage: ...`) and supports `Home`/`End`/`PgUp`/`PgDn` while filtering.
- **Worker Inspector, Dynamic Composer, Markdown & Diffs**: `Ctrl+A` worker inspector now places state, verification, and compact summary above action history. The composer grows dynamically up to 8 rows with wrapped/pasted text, the companion displays the active file path next to running tools, `Ctrl+End latest` appears when scrolled up, markdown lists keep bullet/number prefixes, and inline/split diffs include a `Δ Changes` heading.

## v0.3.0

Adds cross-session persistent memory with deterministic self-improvement, a red-team finding ledger and OPPLAN handoff pipeline, Go AST source scanning, offline evaluation tests, and Arch Linux/Wayland support.

### Highlights

- **Persistent Memory & Self-Improvement (`memory.db`, `/memory`, `skinner memory`)**: Workspace-scoped and global SQLite memory store with automatic secret redaction, advisory prompt delimiters, weighted recall, and deterministic post-turn reflection that reinforces helpful memories and captures recovery/gate-gap lessons. Adds the `[memory]` config block and `memory_*` tools.
- **Red-Team Finding Ledger & OPPLAN Pipeline (`redteam ledger`, `redteam pipeline`)**: Persistent SQLite engagement finding ledger with `AuditGate` 7/7 verification tracking, Markdown/SARIF v2.1.0/JSON export, and deterministic `OPPLAN -> specialist -> verifier -> scribe` handoff planning (`delegate_parallel` payloads). Exposed via CLI, native tools, and the read-only MCP server (`redteam_pipeline`).
- **Go AST Codescan & Offline Eval Suite**: Upgrades `redteam_codescan` to use Go AST parsing for `.go` files (with regex fallback on syntax errors), avoiding false positives such as `r.URL.Query()` and `InsecureSkipVerify: false` while catching real sinks without echoing source snippets. Adds `internal/redteam/eval_test.go` covering `AuditDetect`, `ScanSourceTree`, `AuditGate`, and end-to-end `OPPLAN -> BuildPipeline -> Ledger` flows.
- **Sandbox, Security & Tool Hardening**: Records inspected container image IDs, terminates container process groups cleanly on cancellation, blocks symlinks pointing to ignored or sensitive files in `CheckSensitiveFile`, and hardens `code_search`.
- **Wayland Clipboard, Arch Packaging & Tooling**: Mirrors TUI clipboard copies to `wl-copy` on Linux Wayland sessions (Hyprland/Omarchy), adds `packaging/arch/PKGBUILD` and docs (`docs/arch-omarchy.md`, `docs/memory.md`), pins `staticcheck` and `govulncheck` in CI, fixes isolated benchmark dirs on Windows, and hardens `npm/scripts/fetch-binaries.ps1`.

### Security Notes

- Persistent memory automatically redacts secrets before storage and wraps recalled items in advisory prompt delimiters.
- `redteam_pipeline` emits planning metadata only and never dispatches work; `redteam_codescan` reports path/line/sink/score only without leaking source lines.

## v0.2.0

Adds offline Decepticon-derived verification analyzers and a fail-closed disposable container sandbox.

### Highlights

- **Decepticon-Derived Offline Analyzers**: Five deterministic analyzers extend the suite to 16: `redteam_gate` (seven-question finding-verification gate), `redteam_workflow` (staged red-team/bug-bounty/pentest workflow planner), `redteam_opplan` (OPPLAN document validation, dependency and acceptance checks, ready frontier—never dispatched), `redteam_codescan` (bounded source-to-sink prefiltration reporting path/line/sink/score only), and `redteam_artifacts` (artifact manifest and SHA-256 verification; a matching digest proves consistency, not authorship). Wired through native tools, the read-only MCP server, and `skinner redteam`.
- **Verifier Persona**: The roster grows to 11 model-driven personas with `verifier` owning the finding gate and independently re-checking candidate findings; the workflow `verify` stage maps to it.
- **Fail-Closed Container Sandbox (`skinner sandbox`, `sandbox_exec`)**: Execute one lab-only command in a disposable Docker/Podman container with no network, all capabilities dropped, `no-new-privileges`, a non-root user, a read-only root filesystem, memory/CPU/PID limits, and a bounded workspace copy deleted afterwards. Images are inspected locally and never pulled; `plan` previews the exact invocation, `run` requires `--approve`, and the model tool is approval-gated, fixes the workspace to the session root, redacts credential-shaped output, and is not exposed through the read-only MCP server. Add the `[sandbox]` config block.
- **TUI & Docs Polish**: Show the composer mascot only above the chat box and slightly narrower, refresh README screenshots and logo, and document the new analyzers, personas, sandbox, configuration, and security model.

### Security Notes

- Every new analyzer is a planning or evidence check only: no target contact, exploit execution, credential replay, or external submission.
- The sandbox refuses to run when no Docker/Podman backend or local image is available and never pulls images.

## v0.1.0

Initial release of Skinner — an offline-first offensive-security AI agent harness built in Go.

### Highlights

- **Red-Team Agent Roster (`--persona`, `skinner redteam`)**: Ten model-driven personas (`recon`, `surface`, `detection`, `phishing`, `kit`, `arsenal`, `creds`, `opsec`, `exploit`, `scribe`) backed by 11 deterministic offline analyzers (`redteam_recon`, `redteam_surface`, `redteam_sigma`, `redteam_yara`, `redteam_phish`, `redteam_detect`, `redteam_kit`, `redteam_arsenal`, `redteam_creds`, `redteam_opsec`, `redteam_plan`) and a read-only stdio MCP server (`skinner redteam mcp`).
- **Telemetry Correlation**: `redteam_detect` hunts host, network, and authentication captures and correlates multi-phase entity hits into ordered kill-chain timelines without echoing matched secrets.
- **Offline Security Checks (`skinner security`)**: Offline `headers`, `cookies`, `inventory`, and `monitor` subcommands for HTTP response review, asset diffing, and headless tool-call anomaly detection.
- **Multi-Provider Orchestration & Isolated Workers**: Plan on one provider/model and delegate read-only or isolated `full`-mode workers (`delegate_subagent`, `delegate_parallel`) via `WorkerPersonas`, with live `Ctrl+A` inspection and `/worker` patch review/apply/recovery.
- **Terminal UI, Plain REPL & Headless JSONL**: Bubble Tea v2 terminal UI with the front-facing straw-hat skull companion and three palettes (`skinner`, `phosphor`, `amber`), plus `--tui=false` and `--headless` automation modes.
- **Workspace Confinement, Approvals & Lifecycle Hooks**: Path/symlink/hardlink guards, `.skinnerignore`, unconditional deny-list, secret redaction, child env scrubbing, SQLite session persistence with `/fork` and anchored compaction, and 13 lifecycle hooks.
