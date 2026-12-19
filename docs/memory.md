# Persistent Memory & Self-Improvement

Skinner stores cross-session memories in an owner-only pure-Go SQLite database (`memory.db` under `DataDir()`) so facts, user preferences, operational playbooks, red-team findings, and lessons learned survive across sessions and context compactions.

## Storage & Scopes

| Platform | Path |
| :-- | :-- |
| Linux / macOS | `~/.local/share/skinner/memory.db` (respects `XDG_DATA_HOME`) |
| Windows | `%LOCALAPPDATA%\skinner\memory.db` |

Each memory record has:
- **Scope**: `workspace` (pinned to the normalized repository path) or `global` (shared across workspaces).
- **Kind**: `fact`, `preference`, `lesson`, `playbook`, or `finding`.
- **Feedback counters**: `use_count`, `helpful_count`, `harmful_count`, and `confidence` (`0.05`–`1.0`).
- **Deduplication**: SHA-256 fingerprint over `(scope, workspace, kind, lower(title))` so repeated saves update content, merge tags, and reinforce confidence instead of creating duplicates.

## Agent Tools

| Tool | Read-Only | Purpose |
| :-- | :-- | :-- |
| `memory_recall` | Yes | Ranked retrieval across workspace + global memories (weighted token overlap, workspace locality boost, quality multiplier, recency decay). Available to `read_only` delegated workers. |
| `memory_save` | No | `save`, `feedback`, or `forget` actions for durable facts, preferences, lessons, and playbooks. |

## Prompt Injection & Safety Boundaries

- **Redaction before write**: Every title, content field, and tag passes through `tools.RedactToolOutput` plus an opaque `Bearer <token>` filter before hitting SQLite.
- **Advisory delimiters only**: Recalled memories are injected into the **trailing dynamic section** of the system prompt wrapped in `<<<BEGIN PERSISTENT MEMORY>>>` / `<<<END PERSISTENT MEMORY>>>` with `<<<` markers neutralized. The static prompt prefix remains cache-stable across turns.
- **Zero policy mutation**: Self-improvement never modifies `permissions.deny`, approval modes, sensitive-file matchers, hooks, or workspace files.
- **Terminal sanitization**: `/memory` and `skinner memory` sanitize rendered fields with `safetext.Sanitize`.

## Deterministic Self-Improvement Loop

When `[memory] self_improve = true` (default), Skinner runs a zero-extra-LLM-cost reflection pass (`memory.Reflect`) at the end of each primary model turn:

1. **Outcome reinforcement**: Memories recalled for the turn are reinforced (`+0.05` confidence) on clean completion, or penalized (`-0.12` confidence) on loop-guard stalls or final verification failures. Entries reaching `confidence <= 0.15` with `harmful_count >= 3` are auto-archived.
2. **Lesson extraction**:
   - **Verification recovery**: Records a workspace `lesson` when verification fails earlier in a turn and later passes.
   - **Tool error recovery**: Records a workspace `lesson` with a short redacted error signature (`<= 140` runes) when a tool fails and later succeeds in the same turn.
   - **Loop-guard stalls**: Records a workspace `lesson` capturing why the loop guard stopped the turn.
   - **Red-team gate gaps**: Records a workspace `playbook` listing missing `redteam_gate` checklist rules when a gate audit returns `actionable`.
3. **Auto-pruning**: When active workspace entries exceed `200`, stale unused entries are pruned (`Prune(90, 0.35)`).

## Slash Command & CLI

Inside a session:

```text
/memory list
/memory search <query>
/memory add [global|workspace] [fact|preference|lesson|playbook|finding] <title> :: <content>
/memory forget <id>
/memory prune
/memory stats
```

From the shell:

```sh
skinner memory list [--scope all|workspace|global] [--all] [--limit 50]
skinner memory search <query> [--kind lesson] [--scope all|workspace|global]
skinner memory add "Always run go vet before tagging." --scope global --kind preference --title "Pre-tag check"
skinner memory forget <id> [--delete]
skinner memory prune [--max-age-days 90] [--min-confidence 0.35]
skinner memory stats
skinner memory export [--format json|md] [--scope all|workspace|global] [--all]
```

## Configuration

```toml
[memory]
enabled = true
self_improve = true
max_recall_items = 6
max_prompt_bytes = 3072
```
