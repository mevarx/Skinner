# Skinner Changelog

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
