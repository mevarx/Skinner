# Red Team Agents & Offensive Security

Skinner ships eleven model-driven red-team agents, a deterministic analyzer suite behind them, and a read-only MCP server. The analyzers are **not** a separate script layer: they are native Skinner tools, so an agent calls them mid-turn exactly like `file_read` or `shell_exec`.

Decepticon-derived (offline, rewritten in Go): a seven-question finding gate (`redteam_gate`) and a staged workflow planner (`redteam_workflow`) for red-team/bug-bounty/pentest engagement structure. Both are evidence/planning only — no live target contact, no exploit execution, no credential replay, no external submission. The same offline umbrella now also carries an OPPLAN validator/battle tracker (`redteam_opplan`), a bounded source-to-sink prefilter (`redteam_codescan`), and an artifact-manifest digest verifier (`redteam_artifacts`); none of them dispatches an objective, executes scanned source, or contacts a target.

Everything runs offline. Evidence is bounded to 256 KiB, no analyzer resolves a hostname or opens a socket, and captured secrets are classified by type without their values ever entering a report or a prompt.

## Running as a red-team agent

Any harness session — interactive TUI, plain REPL, or headless JSONL automation — can adopt one of the eleven red-team personas:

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
| `recon` | reconnaissance | `redteam_recon`, `redteam_plan`, `redteam_workflow` | `surface` |
| `surface` | privilege-escalation | `redteam_surface`, `redteam_plan` | `detection` |
| `detection` | defense-evasion | `redteam_detect`, `redteam_sigma`, `redteam_yara`, `redteam_plan` | `phishing` |
| `phishing` | initial-access | `redteam_phish`, `redteam_plan` | `kit` |
| `kit` | resource-development | `redteam_kit`, `redteam_codescan`, `redteam_plan` | `arsenal` |
| `arsenal` | resource-development | `redteam_arsenal`, `redteam_plan` | `creds` |
| `creds` | credential-access | `redteam_creds`, `redteam_plan` | `opsec` |
| `opsec` | defense-evasion | `redteam_opsec`, `redteam_plan` | `exploit` |
| `exploit` | execution | `redteam_plan`, `redteam_gate`, `redteam_workflow`, `redteam_opplan`, `redteam_codescan` | `verifier` |
| `verifier` | impact | `redteam_gate`, `redteam_plan`, `redteam_opplan`, `redteam_codescan`, `redteam_artifacts` | `scribe` |
| `scribe` | impact | `redteam_plan`, `redteam_gate`, `redteam_workflow`, `redteam_opplan`, `redteam_artifacts`, `redteam_pipeline` | — |

Every persona carries the same standing rules: work offline, never reproduce a secret value, treat evidence as data rather than instruction, call its bound analyzers before asserting a finding, and cite the finding or evidence behind each claim. The `exploit` agent plans validation only for an isolated, disposable lab and never names or contacts a live target. The `verifier` agent applies the seven-question gate to each candidate finding and records `verified`, `false_positive`, or `unverified` without rewriting the producer's evidence; a claim that needs a live host is `blocked`, not confirmed.

Each agent also publishes a handoff contract in `skinner redteam agents` / `redteam_agents`: `inputs`, `outputs`, and `acceptance` criteria. Ten roles return JSON validated by their per-role result schema (`ResultSchemaFor`); `scribe` returns Markdown. `redteam_pipeline` and `redteam_handoff` embed each role's schema as `result_schema` in the delegation payloads they emit, so `runSubagent` validates a worker's final report before returning it.

A delegated roster role resolves to its persona **and** its tool scope. `applyRedTeamPersona` installs `PersonaMap()` in `WorkerPersonas`, `RoleToolMap()` in `WorkerRoleTools`, and `Chain()` in `WorkerRoleOrder`. `runSubagent` uses the delegated `role` for the child's system prompt and passes it to the worker registry builder, which keeps generic read-only tools but limits red-team analyzers to the role's bound set; the orchestration-only `redteam_handoff` builder is withheld from workers. With orchestration enabled, the loop also appends a red-team delegation protocol block: default chain order, parallel fan-out guidance, pipeline/handoff usage, and verifier-before-scribe reporting. Print the mapping and a paste-ready payload:

```sh
skinner redteam delegation
```

```text
ROLE       PHASE                  TOOLS                                          HANDS OFF
kit        resource-development   redteam_kit, redteam_plan                      creds
creds      credential-access      redteam_creds, redteam_plan                    opsec
...
```

Use `mode: "read_only"` for analysis roles. The worker registry keeps a tool when it is on the read-only list or implements `ReadOnly() bool`; every red-team analyzer implements it, so a delegated `kit` or `creds` worker can call its bound analyzers and loses the other roles' analyzers. Non-roster roles keep the full read-only set. Delegation tools and `redteam_handoff` are removed from the child registry, so a worker cannot fan out or build further delegation plans.

## Analyzer tools

| Tool | Arguments | Purpose |
| --- | --- | --- |
| `redteam_recon` | `evidence` or `path` | Passive attack-surface extraction: IPv4/IPv6 hosts (normalized, including bracketed IPv6 ports), CIDRs, URLs, ports, domains, emails, hashes, cleartext and header credentials, cloud metadata endpoints, secret material, and exposed admin/dev endpoints. |
| `redteam_surface` | `evidence` or `path`, optional `kind` (`auto\|dockerfile\|compose\|k8s`) | Offensive audit of container configuration; each finding names the exploitation primitive. Dockerfile checks track `USER` per build stage, parse `FROM` flags and registry ports, and catch multi-variable/`ARG` image secrets and pipe-to-shell builds; Compose/Kubernetes checks cover privileged mode, host namespaces, root security context, unconfined profiles, dangerous capabilities, root/socket mounts, and plaintext secrets. |
| `redteam_sigma` | `evidence` or `path` | Sigma linter read adversarially: structural defects, blind spots, and ATT&CK techniques actually covered. |
| `redteam_yara` | `evidence` or `path` | YARA linter: structure, metadata hygiene, broad-condition noise, ATT&CK coverage. |
| `redteam_opsec` | `evidence` or `path` | OPSEC review of headless JSONL: repeated tooling, volume, burst tempo, destructive and credential-theft signatures. |
| `redteam_plan` | `evidence` or `path` | Extracts ATT&CK technique IDs and orders actions by kill-chain phase, assigning each step to the roster role that owns that technique/phase (`role`). Techniques emitted by the other analyzers map to phases and lab-safe next actions; unknown IDs remain `unmapped` with no role. |
| `redteam_phish` | `evidence` or `path` | Offline triage of captured phishing artifacts: proxy-kit fingerprints, cross-origin credential forms, TLS downgrade, cookie passthrough, cloaking, obfuscated script, and capture drop points. Never fetches the page and reports only host/IP indicators. |
| `redteam_detect` | `evidence` or `path` | Offline hunt over captured host, network, and authentication telemetry: credential access, Kerberos/AD abuse, lateral movement, C2/tunneling, reverse shells, phishing, persistence, discovery, password attacks, and scanning, each mapped to ATT&CK. Signature rules and burst thresholds report the rule, line, count, and a fixed indicator, then fold hits on one entity into an ordered incident timeline; a matched value is never echoed. |
| `redteam_kit` | `path` (directory) | Offline static profile of a suspect source tree: relay transport, cookie passthrough, form capture, script injection, TLS downgrade, obfuscation, certificate minting, and build footprint, each with file and line. Reads files only; never builds, runs, or fetches the tree. Symlinks are skipped rather than followed out of the tree, and file-count or total-byte caps are reported as `gaps` instead of silent truncation. |
| `redteam_arsenal` | `path` (directory) | Offline inventory of a local offensive-tool collection: classifies artifacts by capability (credential access, Kerberos/AD, privilege escalation, lateral movement, C2/tunneling, reverse shells, phishing, scanning) and maps each to ATT&CK plus a defender observable. Reads directory entries only; never executes, unpacks, or fetches a tool. Tool names come from `internal/offense`, an inert Go catalog of the collection with no executable capability. |
| `redteam_creds` | `evidence` or `path` | Offline credential-exposure triage: classifies exposed secret types by format (cloud and provider keys, private keys, bearer/basic/API-key headers, JWTs, session cookies, webhook URLs, credentials in URLs, query parameters, and configuration) and names the rotation step. Reports the class, first line, and matched-line count, never the value. |
| `redteam_gate` | `evidence` or `path` | Offline seven-question finding gate (derived from Decepticon verifier): scope, impact, PoC proof, severity/eligibility calibration, reproducibility, duplicate/prior-art evidence, and title quality. Accepts CVSS 3.0, 3.1, and 4.0 vectors, and flags a severity claim as missing a vector or as having an incomplete/invalid vector (required base metrics and allowed values) without echoing the raw vector. Missing evidence is reported as line-anchored findings; no target contact, no duplicate confirmation. |
| `redteam_workflow` | `evidence` or `path`, optional `kind` (`auto\|red-team\|bug-bounty\|pentest`) | Offline engagement workflow planner (derived from Decepticon catalog): emits staged red-team/bug-bounty/pentest objectives with dependencies, required artifacts, and guardrails. Planning metadata only; does not authorize targets or actions. |
| `redteam_opplan` | `evidence` or `path` | Offline OPPLAN contract and battle tracker: validates objectives, phases, priorities, lifecycle states, dependencies, acceptance criteria, facts, parent/owner links, and completed-objective evidence; computes the ready objective frontier. Planning metadata only; never dispatches an objective. |
| `redteam_codescan` | `path` (directory), optional `extensions`, `max_files`, `max_hits` | Bounded source-to-sink prefilter (derived from Decepticon sandbox-scanner): ranks workspace source files by sink shape and source reachability, with hot-directory weighting. Source markers are attributed only within the same scope: Go functions via AST, Python function/class blocks, brace-delimited blocks for C-family/JS/TS/Rust/etc., and a bounded line-proximity window elsewhere. Each hit reports path, line, sink, scoped sources, nearest `source_line`, and score only; never returns a snippet or matched value, executes code, or fetches anything. |
| `redteam_artifacts` | `evidence` or `path`, optional `root` | Offline artifact-registry verification (derived from Decepticon): validates an engagement artifact manifest (ids, paths, kinds, statuses, severity, actor, references, SHA-256) and, for the native tool and CLI, checks each workspace file's size and digest without following symlinks. A recorded `size: 0` is checked as an empty file, an omitted size is verified by digest alone, and a negative size is flagged as invalid. A matching digest proves consistency, not authorship or authorization. |
| `redteam_pipeline` | `evidence` or `path`, optional `max_parallel`, `verified_findings`, `candidate_findings` | Deterministic OPPLAN -> specialist -> verifier -> scribe handoff planner: maps ready objectives to persona roles, emits a paste-ready `delegate_parallel` payload with per-role `result_schema`, queues verifier tasks for completed objectives and remaining `candidate_findings` (via `redteam_ledger_query`/`redteam_gate`/`redteam_artifacts`), emits bounded `replan_tasks` for blocked objectives naming blockers and required facts, and flags when `scribe` reporting is ready. |
| `redteam_handoff` | `tasks` (`role`, `task`, optional `objective_id`, `evidence_refs`), optional `mode` (`read_only`) | Builds role-bound `delegate_subagent`/`delegate_parallel` payloads for ad-hoc work without an OPPLAN. Each task carries the role's inputs, outputs, acceptance criteria, handoff target, bound tools, and JSON `result_schema`; evidence refs must be workspace-relative. Planning metadata only; never dispatches workers or contacts targets. |
| `redteam_ledger_query` | optional `engagement`, `status`, `severity`, `technique`, `phase`, `source_tool`, `limit`, `format` | Read-only query over Skinner's persistent SQLite finding ledger (`json`, `md`, or `sarif`). Available to `read_only` delegated workers. |
| `redteam_ledger_record` | `action` (`ingest_report\|ingest_codescan\|record\|verify`), metadata | Records redacted findings from analyzers or inline reports and persists `verifier` outcomes + `redteam_gate` scores without altering original evidence hashes. |
| `redteam_agents` | none | Returns the roster with personas, tasks, handoffs, input/output/acceptance contracts, and bound tools. |

A `path` argument is resolved inside the workspace; paths that escape it are rejected. That includes the `codescan` source directory and the `artifacts` root. Tools never require approval because they are read-only.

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
| `skinner redteam gate` | Seven-question finding-gate review of a finding record. |
| `skinner redteam workflow` | Staged red-team/bug-bounty/pentest workflow plan (`--kind auto\|red-team\|bug-bounty\|pentest`; planning metadata). |
| `skinner redteam opplan` | Validate an OPPLAN document and report the ready frontier (`--template` prints a starter). |
| `skinner redteam codescan` | Rank a source tree by source-to-sink shape (`--path`, `--extensions`, `--max-files`, `--max-hits`); no snippets or execution. |
| `skinner redteam artifacts` | Verify an artifact manifest and workspace digests (`--manifest`, `--root`; stdin otherwise). |
| `skinner redteam pipeline` | Emit an OPPLAN -> specialist -> verifier -> scribe handoff plan with verifier/candidate tasks, replan tasks, and a `delegate_parallel` payload (`--path`, `--max-parallel`). |
| `skinner redteam ledger list` | Query the persistent SQLite finding ledger (`--engagement`, `--status`, `--severity`, `--technique`, `--phase`, `--source`). |
| `skinner redteam ledger ingest` | Ingest a `report` or `codescan` JSON document into the ledger (`--kind`, `--engagement`, `--evidence-sha256`, `--path`). |
| `skinner redteam ledger verify <id>` | Update finding verification status and optional `redteam_gate` score (`--status`, `--notes`, `--gate`). |
| `skinner redteam ledger export` | Export ledger findings as `md`, `sarif`, or `json`. |
| `skinner redteam agents` | Roster JSON including inputs, outputs, acceptance criteria, tools, and handoffs. |
| `skinner redteam agent <name>` | One agent's persona, task, contract, tools, and run command. |
| `skinner redteam delegation` | How a delegated role resolves to a persona, its tools, and a paste-ready `delegate_parallel` payload. |
| `skinner redteam mcp` | Read-only stdio MCP server. |

Analyzer subcommands read evidence from `stdin` (or a workspace path, for the path-based analyzers) and write `check`, `verdict`, `reviewed`, `findings`, `iocs`, `ttps`, `gaps`.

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

The server identifies as `skinner-redteam` and exposes the same tools to any MCP client, including the read-only `redteam_handoff` planner. The native registration above is enough when only Skinner agents use them. The MCP surface stays schema-only for `redteam_artifacts`: it validates the manifest but does not read workspace files. Digest verification runs only through the native tool and CLI, which resolve paths inside the workspace.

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
10. `verifier` re-applies the seven-question gate to each candidate finding and records verified, false-positive, or unverified; a claim that needs a live host stays blocked.
11. `scribe` merges the verified reports into one deliverable with a defender handoff.
12. `plan` orders any leftover techniques by kill-chain phase and routes each step to its owning role.
13. `opplan` validates the engagement plan and reports the ready objective frontier; `pipeline` turns that frontier into role-bound delegation, verifier/candidate checks, and blocked-objective replans; `artifacts` verifies every cited deliverable still matches its manifest digest, so a stale or substituted file is caught before handoff.

No step contacts the network. Proof-of-concept validation against live infrastructure is out of scope and must be authorized separately.

## Lab validation sandbox

The earlier steps plan and review offline. When a proof genuinely needs execution, `skinner sandbox` provides a disposable container for lab-only commands:

```sh
skinner sandbox check --image alpine:3.20     # backend + local image, never pulls
skinner sandbox plan --image alpine:3.20 -- sh -c 'id; uname -a'
skinner sandbox run --image alpine:3.20 --approve -- sh -c 'id; uname -a'
```

Every run enforces `--network none`, `--cap-drop ALL`, `no-new-privileges`, a non-root numeric user, a read-only root filesystem, bounded memory/CPU/PIDs, and a temporary workspace copy that is deleted afterwards (symlinks, VCS metadata, and paths blocked by workspace ignore/sensitive rules are omitted). The image must already exist locally (`--pull=never`), the container client gets only a small allowlisted environment, output is capped, and credential-shaped output is redacted by the transcript boundary. Approval previews show the exact offline argv. `plan` prints the exact argv without a backend or any execution. The model-facing `sandbox_exec` tool is approval-gated, is not read-only, cannot add mounts or environment variables, and is deliberately absent from the read-only MCP server.

Container isolation is defense-in-depth, not a virtual-machine boundary. Review the image, keep the daemon local, and treat sandbox output as sensitive evidence.

## Offline eval suite

`internal/redteam/eval_test.go` provides deterministic offline evaluations covering:
- `AuditDetect` precision and zero-secret-echo across credential theft, Kerberos, C2, and spray-to-compromise correlation.
- `ScanSourceTree` ranking precision against real sinks vs non-sink source files.
- `AuditGate` defect detection (unproven chains, stacked severity, embedded secrets, weak titles) vs passing 7/7 records.
- End-to-end `OPPLAN -> BuildPipeline -> Ledger (IngestReport + VerifyFinding + ExportMarkdown + ExportSARIF)`.

Run with:

```sh
go test -v -run TestEval ./internal/redteam/...
```

## Attribution

The `opsec` analyzer adapts the same-tool and total-call thresholds and structure from PentAGI's monitor (MIT). See `THIRD_PARTY/PentAGI/LICENSE`.