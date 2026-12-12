# Skinner Changelog

## v0.1.0

Initial release of Skinner — an offline-first offensive-security AI agent harness built in Go.

### Highlights

- **Red-Team Agent Roster (`--persona`, `skinner redteam`)**: Ten model-driven personas (`recon`, `surface`, `detection`, `phishing`, `kit`, `arsenal`, `creds`, `opsec`, `exploit`, `scribe`) backed by 11 deterministic offline analyzers (`redteam_recon`, `redteam_surface`, `redteam_sigma`, `redteam_yara`, `redteam_phish`, `redteam_detect`, `redteam_kit`, `redteam_arsenal`, `redteam_creds`, `redteam_opsec`, `redteam_plan`) and a read-only stdio MCP server (`skinner redteam mcp`).
- **Telemetry Correlation**: `redteam_detect` hunts host, network, and authentication captures and correlates multi-phase entity hits into ordered kill-chain timelines without echoing matched secrets.
- **Offline Security Checks (`skinner security`)**: Offline `headers`, `cookies`, `inventory`, and `monitor` subcommands for HTTP response review, asset diffing, and headless tool-call anomaly detection.
- **Multi-Provider Orchestration & Isolated Workers**: Plan on one provider/model and delegate read-only or isolated `full`-mode workers (`delegate_subagent`, `delegate_parallel`) via `WorkerPersonas`, with live `Ctrl+A` inspection and `/worker` patch review/apply/recovery.
- **Terminal UI, Plain REPL & Headless JSONL**: Bubble Tea v2 terminal UI with the front-facing straw-hat skull companion and three palettes (`skinner`, `phosphor`, `amber`), plus `--tui=false` and `--headless` automation modes.
- **Workspace Confinement, Approvals & Lifecycle Hooks**: Path/symlink/hardlink guards, `.skinnerignore`, unconditional deny-list, secret redaction, child env scrubbing, SQLite session persistence with `/fork` and anchored compaction, and 13 lifecycle hooks.
