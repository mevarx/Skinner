# Security notes

Skinner is an offensive-security (offsec) AI agent harness: its 16 red-team analyzers (`skinner redteam`), offline HTTP/inventory/trace checks (`skinner security`), and read-only MCP server (`skinner redteam mcp`) all operate offline over bounded inputs without touching the network or echoing secret values (see [redteam.md](redteam.md)). The separate container sandbox (`skinner sandbox`, `sandbox_exec`) is the only execution surface: it is approval-gated, never read-only, never exposed over MCP, and runs with no network over a disposable workspace copy.

This file records the harness's own security posture — specifically dependency-related security decisions that reviewers and future
maintainers must not silently reverse. It documents risks that are **accepted**, and
the dependencies that were **removed** rather than accepted or bumped.

## Disposable container sandbox

`skinner sandbox` and the model-facing `sandbox_exec` tool are the only
execution surfaces that start a container. They are fail-closed and constrained
by construction:

- The backend is resolved locally (`docker` or `podman` on `PATH`); the image is
  checked with `image inspect` and is never pulled (`--pull=never`). A missing
  backend or image refuses the run before any container starts.
- Every run fixes `--network none`, `--cap-drop ALL`,
  `--security-opt no-new-privileges`, a non-root numeric user, a read-only root
  filesystem, a bounded `/tmp` tmpfs, memory/CPU/PID limits, and
  `--log-driver none`.
- The host workspace is copied into a temporary directory, excluding symlinks,
  VCS metadata, ignored paths, and sensitive files (the same policy the file
  tools enforce), with file-count and byte caps. Only that copy is mounted, as
  `/workspace`, and it is deleted after the run. Timeouts and cancellation
  force-remove the container by name.
- The container client receives a small allowlisted environment (PATH,
  home/temp, Docker/Podman client settings). Application secrets, proxy
  variables, and provider keys are not forwarded.
- `sandbox_exec` requires approval, is never read-only, fixes the workspace to
  the session root, cannot add mounts/capabilities/environment variables, and
  is not registered in the read-only MCP server. The CLI `run` path requires
  `--approve`; `plan` performs no execution.

Limits that remain accepted: container isolation is defense-in-depth, not a
virtual-machine boundary; a local container daemon is root-equivalent on the
host, so only run images and daemons you trust; and command output may contain
sensitive values produced inside the sandbox, so it is capped and
credential-shaped output is redacted before it reaches the transcript; treat
it as evidence rather than pasted into reports.

## Vulnerability tracking

`govulncheck` is the tracking mechanism for the advisories referenced below. CI runs
`govulncheck ./...` on every push and pull request; findings are triaged against this
document. If that CI job is missing or red, treat the dependency posture as
unverified and run it locally before a release:

```sh
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

A finding is only actionable if it is *reachable* from Skinner code. Unreachable
advisories are recorded here as accepted, with the reason.

## Toolchain floors

The minimum toolchain is **Go 1.26.12**, with `golang.org/x/net v0.64.0`.
Go 1.26.12 fixes reachable `net/http` advisories `GO-2026-7049`,
`GO-2026-7051`, and `GO-2026-7052`. The fixes for `GO-2026-7051` and
`GO-2026-7052` are also in `golang.org/x/net v0.64.0`.

## Known accepted risks / dependencies

### Ollama provider (local client, upstream module removed)

`github.com/ollama/ollama` is **not** a dependency. Every published advisory for it
(`GO-2025-4251`, `GO-2025-3824`, `GO-2025-3695`, `GO-2025-3689`, `GO-2025-3582`,
`GO-2025-3559`, `GO-2025-3558`, `GO-2025-3557`) has `introduced: 0` and no fixed
version, so no module upgrade can clear them; bumping the module was never a
remediation. Skinner now talks to the Ollama HTTP API through a minimal client in
`internal/provider/ollama.go` built only on the standard library, and no upstream
Ollama package is imported or linked.

The client surface is deliberately small and auditable:

- `GET /api/tags` for model listing and `POST /api/chat` for streaming chat, decoded
  as newline-delimited JSON with a bounded scanner buffer. Non-2xx responses are
  surfaced as errors with a limited error body.
- `OLLAMA_HOST` is resolved locally (scheme, host, port, and default port
  normalization), matching the behavior Skinner previously inherited from
  `envconfig.Host()`.
- `OLLAMA_AUTH` optionally signs requests for ollama.com with an ed25519 key, using
  the same header scheme the upstream client used; plain local hosts send no auth.
- The provider never uses `http.DefaultClient`. It builds its own `http.Client` with
  a 10-minute whole-turn timeout (`ollamaRequestTimeout`), a 30s dial timeout, a 15s
  TLS handshake timeout, and `NewRetryTransport` (`internal/provider/retry.go`),
  which replays idempotent methods only — a `/api/chat` POST is never duplicated.
- Truncation is propagated (`done_reason` → `StreamChunk.FinishReason`) instead of
  being dropped, so a token-limit stop is visible to the agent loop and the user.

Removal policy: do not reintroduce the upstream module. If it is proposed again,
govulncheck must report zero reachable advisories for it at a version that exists,
and that version must actually be fixed — do not record these GO-IDs as accepted.

### `github.com/go-git/go-git/v5` (gitignore parsing only) — accepted, not removed

Only `internal/ignore/ignore.go` imports go-git:
`github.com/go-git/go-git/v5/plumbing/format/gitignore` (`ParsePattern`,
`NewMatcher`). No other package imports go-git, and no go-git plumbing, storage, or
transport code is reachable from Skinner.

Removing the dependency (local matcher or `github.com/sabhiram/go-gitignore`
behind the existing `ignore.Matcher` interface) was evaluated and **rejected** for
now, because exact pattern parity could not be guaranteed. The behaviors that a
replacement must reproduce are gitignore-engine details, not obvious rules:

- Non-slash patterns are matched against **any** path segment; the `dirOnly` flag is
  only enforced on the final segment. This is why `secrets/` ignores
  `secrets/key.txt` and why `build/` matches when `isDir` is true.
- Patterns containing `/` switch to a glob matcher with `**` support; a leading `/`
  becomes an empty first segment, so root anchoring is produced by the engine.
- Segment globbing delegates to `filepath.Match`, which has OS-specific path
  separator and escape behavior on Windows — the ignore tests run on Windows and
  macOS in CI.
- Precedence is last-match-wins over the reversed pattern list, so negation
  (`!pattern`) only wins when it appears after the pattern it overrides.
- Case-insensitivity is implemented by lowercasing both the patterns and the path
  segments before matching (`IsCaseInsensitiveFS()`), and `.skinnerignore` takes
  precedence over `.gitignore` in Skinner, not in go-git.

`github.com/sabhiram/go-gitignore` compiles patterns into a single ordered regex
list; its negation and directory-only handling differ from the segment/`filepath.Match`
model above, so swapping it would change behavior for anchored and negated
patterns even where the existing tests pass by luck. A local reimplementation would
have to carry the same quirks to be a true drop-in.

Accepted cost: go-git's transitive dependency set (`gcfg`, `billy`, and friends)
stays in `go.mod`/`go.sum` and is scanned by govulncheck. Re-evaluate removal when a
reachable advisory is reported for `plumbing/format/gitignore`, or when a parity
harness covering anchored, negated, dir-only, case-folded, and
`.skinnerignore`-precedence cases exists and passes on Linux, macOS, and Windows.
Until then the dependency stays and this status is the recorded rationale.

## Hardlink identity checks and their cache

`SensitiveIdentitySet` (`internal/tools/workspace.go`) collects the `FileInfo` of
every sensitive file in the workspace so `file_read`, `file_write`, `file_patch`,
and `code_search` can refuse hardlink aliases by inode identity (`os.SameFile`)
rather than by name. Walking the whole workspace on every tool call is O(workspace),
so the result is cached per normalized workspace root **and** sensitive matcher for
30 seconds (`sensitiveIdentityCacheTTL`). The returned slice is shared between
callers and must be treated as read-only; callers must never mutate or append to it.

Cache freshness:

- A successful `file_write` or `file_patch` calls
  `InvalidateSensitiveIdentityCache(root)` immediately after the bytes land on disk,
  so approvals and later checks in the same turn never see pre-write identities.
  Previews and refused/failed writes do not invalidate anything.
- The TTL only bounds drift from changes Skinner did not make (external processes
  creating or removing hardlinks). Invalidating one root never evicts another root.

The in-workspace walk cannot see the *original* path of a hardlink that lives
outside the workspace: `ln ~/.ssh/id_rsa notes.txt` creates an in-workspace name
whose only other links are elsewhere. To cover the common credential files, the
identity set also stats a fixed list of external paths relative to the user's home
directory (`~/.ssh/id_rsa`, `~/.ssh/id_ed25519`, `~/.aws/credentials`,
`~/.kube/config`, `~/.netrc`, `~/.npmrc`) and includes their identities. Their
`FileInfo` is only used for `SameFile` comparison; no content is read and no
in-workspace file is blocked unless it actually shares the inode.

Known remaining gap (accepted): a hardlink to an external sensitive file **not** in
that fixed list is not detected by the walk. Path confinement (`ValidatePath`) still
stops Skinner from opening a path outside the workspace by name, but a hardlink
created inside the workspace is a legitimate in-workspace path and can expose the
external file's content. Closing this generally requires kernel-enforced path
resolution that rejects hardlink aliases, e.g. `openat2(RESOLVE_BENEATH)` on Linux
or `O_NOFOLLOW` plus identity verification at open time; until then the fixed
external probe list plus the 30-second cache bound the exposure.

## MCP limitations

MCP servers are untrusted child processes, and the integration deliberately stops
short of a full supervisor. Known limitations, accepted for now:

- **No push notifications.** `notifications/tools/list_changed` is ignored. A
  server whose tool list changes after startup keeps its old registrations; picking
  up new or removed tools requires restarting Skinner (or re-adding the server).
- **Server processes are scrubbed-env children.** They are spawned through
  `tools.ScrubbedEnv` plus the configured `env` map, so credential-shaped
  variables are absent, but the server still runs with the user's privileges and
  full filesystem access. Only configure servers you trust.
- **Dead servers are restarted on demand.** When a server process exits, its tools
  stay registered; the next call to one of them restarts and re-initializes the
  server before dispatch. A disconnect during a call reports an unknown outcome.
  Calls are never automatically replayed. An unknown mutation outcome stops the
  agent turn so the user can verify the result before requesting a retry. A failed restart surfaces as an
  `MCP server "<name>" unavailable: ...` tool error, and after `CloseAll` no
  further restarts are attempted. Restarts are serialized with shutdown, so a
  restart cannot resurrect a process after Skinner begins closing servers.
- **Read-only MCP grants require local trust.** Under the individual MCP server
  configuration, set `trusted_read_only_tools = ["tool_name"]` using the exact
  advertised tool names. The default is empty. A tool must also advertise
  `readOnlyHint` to qualify for the per-turn grant or parallel read execution.
- **Advertised metadata is capped.** A server advertising more than 200 tools is
  rejected outright; individual tools with a name over 128 bytes, a description
  over 8 KiB, or an input schema over 32 KiB are skipped (and reported) rather than
  truncated. This bounds context flooding from a hostile or broken server.
