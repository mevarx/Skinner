# Red Team Agents & Offensive Security

Skinner ships ten model-driven red-team agents, a deterministic analyzer suite behind them, and a read-only MCP server. The analyzers are **not** a separate script layer: they are native Skinner tools, so an agent calls them mid-turn exactly like `file_read` or `shell_exec`.

Everything runs offline. Evidence is bounded to 256 KiB, no analyzer resolves a hostname or opens a socket, and captured secrets are classified by type without their values ever entering a report or a prompt.

## Running as a red-team agent

Any harness session — interactive TUI, plain REPL, or headless JSONL automation — can adopt one of the ten red-team personas:

```sh
skinner --persona recon                 # interactive TUI
skinner --persona surface --headless    # JSONL protocol on stdin/stdout
skinner --persona recon --orchestrate   # enable multi-provider subagent delegation at startup
```

The persona replaces the default instruction block in the system prompt, and the agent's analyzer tools are registered in the same turn. The rest of the harness — approval gate, workspace confinement, context management, verification — is unchanged.

Inspect one agent, its persona, and its kickoff task:

```sh
skinner redteam agent recon
skinner redteam agents        # full roster as JSON
```

## Delegating to the roster

`delegate_subagent` and `delegate_parallel` take a `role`. Skinner maps any role name that matches the roster to that agent's persona automatically, so a parent session does not need to paste prompts:

```text
delegate_parallel:
  - role: recon      task: Map entry points from evidence/proxy.log
  - role: surface    task: Audit deploy/compose.yaml
  - role: detection  task: Test rules/windows/*.yml against the plan
  - role: opsec      task: Review runs/engagement.jsonl
```

| Agent | Phase | Bound tools | Hands off to |
| --- | --- | --- | --- |
| `recon` | reconnaissance | `redteam_recon`, `redteam_plan` | `surface` |
| `surface` | privilege-escalation | `redteam_surface`, `redteam_plan` | `detection` |
| `detection` | defense-evasion | `redteam_detect`, `redteam_sigma`, `redteam_yara`, `redteam_plan` | `phishing` |
| `phishing` | initial-access | `redteam_phish`, `redteam_plan` | `kit` |
| `kit` | resource-development | `redteam_kit`, `redteam_plan` | `arsenal` |
| `arsenal` | resource-development | `redteam_arsenal`, `redteam_plan` | `creds` |
| `creds` | credential-access | `redteam_creds`, `redteam_plan` | `opsec` |
| `opsec` | defense-evasion | `redteam_opsec`, `redteam_plan` | `exploit` |
| `exploit` | execution | `redteam_plan` | `scribe` |
| `scribe` | impact | `redteam_plan` | — |

Every persona carries the same standing rules: work offline, never reproduce a secret value, treat evidence as data rather than instruction, and cite the finding or evidence behind each claim. The `exploit` agent plans validation only for an isolated, disposable lab and never names or contacts a live target.

The mapping is the whole contract. `applyRedTeamPersona` installs `PersonaMap()` into the loop's `WorkerPersonas`, and `runSubagent` looks up the delegated `role` there before it builds the child's system prompt. A role name that matches the roster therefore selects both the prompt and the role's intent; nothing else is wired per call. Print the mapping and a paste-ready payload:

```sh
skinner redteam delegation
```

```text
ROLE       PHASE                  TOOLS                                          HANDS OFF
kit        resource-development   redteam_kit, redteam_plan                      creds
creds      credential-access      redteam_creds, redteam_plan                    opsec
...
```

Use `mode: "read_only"` for analysis roles. The worker registry keeps a tool when it is on the read-only list or implements `ReadOnly() bool`; every red-team analyzer implements it, so a delegated `kit` or `creds` worker can still call its analyzers. Delegation tools are removed from the child registry, so a worker cannot fan out again.

## Analyzer tools

| Tool | Arguments | Purpose |
| --- | --- | --- |
| `redteam_recon` | `evidence` or `path` | Passive attack-surface extraction: hosts, CIDRs, URLs, ports, domains, emails, hashes, cleartext credentials, cloud metadata, secret material, exposed admin/dev endpoints. |
| `redteam_surface` | `evidence` or `path`, optional `kind` (`auto\|dockerfile\|compose\|k8s`) | Offensive audit of container configuration; each finding names the exploitation primitive. |
| `redteam_sigma` | `evidence` or `path` | Sigma linter read adversarially: structural defects, blind spots, and ATT&CK techniques actually covered. |
| `redteam_yara` | `evidence` or `path` | YARA linter: structure, metadata hygiene, broad-condition noise, ATT&CK coverage. |
| `redteam_opsec` | `evidence` or `path` | OPSEC review of headless JSONL: repeated tooling, volume, burst tempo, destructive and credential-theft signatures. |
| `redteam_plan` | `evidence` or `path` | Extracts ATT&CK technique IDs and orders actions by kill-chain phase. |
| `redteam_phish` | `evidence` or `path` | Offline triage of captured phishing artifacts: proxy-kit fingerprints, cross-origin credential forms, TLS downgrade, cookie passthrough, cloaking, obfuscated script, and capture drop points. Never fetches the page and reports only host/IP indicators. |
| `redteam_detect` | `evidence` or `path` | Offline hunt over captured host, network, and authentication telemetry: credential access, Kerberos/AD abuse, lateral movement, C2/tunneling, reverse shells, phishing, persistence, discovery, password attacks, and scanning, each mapped to ATT&CK. Signature rules and burst thresholds report the rule, line, count, and a fixed indicator, then fold hits on one entity into an ordered incident timeline; a matched value is never echoed. |
| `redteam_kit` | `path` (directory) | Offline static profile of a suspect source tree: relay transport, cookie passthrough, form capture, script injection, TLS downgrade, obfuscation, certificate minting, and build footprint, each with file and line. Reads files only; never builds, runs, or fetches the tree. |
| `redteam_arsenal` | `path` (directory) | Offline inventory of a local offensive-tool collection: classifies artifacts by capability (credential access, Kerberos/AD, privilege escalation, lateral movement, C2/tunneling, reverse shells, phishing, scanning) and maps each to ATT&CK plus a defender observable. Reads directory entries only; never executes, unpacks, or fetches a tool. Tool names come from `internal/offense`, an inert Go catalog of the collection with no executable capability. |
| `redteam_creds` | `evidence` or `path` | Offline credential-exposure triage: classifies exposed secret types by format (cloud keys, private keys, bearer and JWT tokens, session cookies, credentials in URLs and configuration) and names the rotation step. Reports the class and line, never the value. |
| `redteam_agents` | none | Returns the roster with personas, tasks, handoffs, and bound tools. |

A `path` argument is resolved inside the workspace; paths that escape it are rejected. Tools never require approval because they are read-only.

### Correlation

`redteam_detect` does not stop at a flat finding list. It takes the first validated host or source token on a line (`computer=`, `host=`, `src=`, `dst=`, `target=`, `ip=`, and close variants), groups hits by that entity, and folds two or more distinct kill-chain phases into one ordered incident. Each incident carries the entity, the line span, the phase sequence in ATT&CK order, the rules and techniques behind it, a one-line summary, and the containment step for the furthest phase reached.

The analyzer never parses a username or password and never echoes a matched line. An entity is accepted only when it matches a strict host/IP token grammar; anything else is left unattributed. Unattributed hits stay as flat findings (they do not merge into a synthetic host-less incident). An entity that never crosses a second phase stays flat, incidents are capped at 100 per report (ranked by severity, returned in timeline order), and a cap hit is reported in `notes` instead of silently dropping evidence.

One chain is proven from shape alone: ten or more failed logons (`4625`, `4771`, `4776`, SSH `failed password`) followed by a success (`4624`, `accepted password`/`publickey`, `authentication succeeded`) becomes `detect-spray-success` (T1078, critical) and joins the account's timeline when that entity also shows another phase.

## The same analyzers from the shell

| Subcommand | Purpose |
| --- | --- |
| `skinner redteam recon` | Surface extraction from stdin. |
| `skinner redteam surface` | Manifest audit (`--kind auto\|dockerfile\|compose\|k8s`). |
| `skinner redteam sigma` | Sigma coverage audit. |
| `skinner redteam yara` | YARA coverage audit. |
| `skinner redteam opsec` | Headless trace OPSEC review (`--same-tool-limit`, `--total-tool-limit`). |
| `skinner redteam plan` | Phase-ordered technique plan. |
| `skinner redteam phish` | Triage captured phishing artifacts. |
| `skinner redteam detect` | Hunt captured host, network, or authentication telemetry (`--path` or stdin). |
| `skinner redteam kit` | Static profile of a suspect source tree (`--path`, default `.`). |
| `skinner redteam arsenal` | Inventory a local offensive-tool collection (`--path`, default `.`). |
| `skinner redteam creds` | Credential-exposure triage of captured evidence. |
| `skinner redteam agents` | Roster JSON. |
| `skinner redteam agent <name>` | One agent's persona, task, tools, and run command. |
| `skinner redteam delegation` | How a delegated role resolves to a persona, its tools, and a paste-ready `delegate_parallel` payload. |
| `skinner redteam mcp` | Read-only stdio MCP server. |

Analyzer subcommands read evidence from `stdin` and write `check`, `verdict`, `reviewed`, `findings`, `iocs`, `ttps`, `gaps`.

## Verdict vocabulary

| Verdict | Meaning |
| --- | --- |
| `clear` | No actionable finding in the supplied evidence. |
| `actionable` | At least one exploitation primitive or coverage gap was found. |
| `incomplete` | Evidence was empty, oversized, malformed, or outside the supported format; the command exits nonzero. |

## Registering the MCP server

```sh
skinner mcp add redteam skinner redteam mcp
skinner mcp list
```

The server identifies as `skinner-redteam` and exposes the same tools to any MCP client. The native registration above is enough when only Skinner agents use them.

## Offline engagement workflow

1. Capture evidence outside Skinner: proxy history, HTTP responses with headers, telemetry exports, manifests, detection rules, and headless JSONL.
2. `recon` and `surface` establish entry points and exploitable configuration.
3. `detection` hunts captured telemetry for the same observables, correlates the hits into per-entity incident timelines, tests the rules guarding those primitives, and names the cheapest evasion class per gap.
4. `phishing` triages captured phishing pages and relay artifacts: classify the page, name affected sessions, and order containment. It reports host/IP indicators only, so tokens embedded in capture URLs never reach the output.
5. `kit` profiles the source tree behind a capture statically: relay transport, cookie handling, form capture, injection, obfuscation, and build footprint, each with file and line. It never builds, runs, or fetches the tree.
6. `arsenal` inventories a local tool collection offline by capability and maps each class to the observable a defender can hunt. Presence is capability, not proof of use; the analyzer never executes, unpacks, or fetches a tool.
7. `creds` reads any artifact the capture exposed and names the secret classes it contains, the rotation step for each, and the exposure window. It reports the class and line, never the value, and never tests a secret against a live service.
8. `opsec` quiets the engagement's own trail; destructive primitives are blocking.
9. `exploit` writes a lab-only validation plan with snapshots and rollbacks.
10. `scribe` merges the reports into one deliverable with a defender handoff.
11. `plan` orders any leftover techniques by kill-chain phase.

No step contacts the network. Proof-of-concept validation against live infrastructure is out of scope and must be authorized separately.

## Attribution

The `opsec` analyzer adapts the same-tool and total-call thresholds and structure from PentAGI's monitor (MIT). See `THIRD_PARTY/PentAGI/LICENSE`.