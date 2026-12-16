package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mevarx/Skinner/internal/ignore"
	"github.com/mevarx/Skinner/internal/tools"
)

// ExecTool exposes the sandbox to a running agent. It requires explicit
// approval, is not read-only, and can only mount the session workspace. The
// caller cannot add mounts, capabilities, environment variables, or a network.
type ExecTool struct {
	Engine        *Engine
	WorkspaceRoot string
	Image         string
	Memory        string
	CPUs          string
	PIDs          int
	Timeout       time.Duration

	// SensitiveMatcher applies the session's ignore and sensitive-file policy
	// to the disposable workspace copy.
	SensitiveMatcher *ignore.SensitiveMatcher
}

// Spec implements tools.Tool.
func (t *ExecTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "sandbox_exec",
		Description: "Run one command in a disposable, offline container sandbox: no network, all capabilities dropped, non-root, read-only root filesystem, bounded memory/CPU/PIDs, and a temporary workspace copy that is deleted afterwards. The image must already exist locally; nothing is pulled. Approval is required and every call is recorded as an execution.",
		Parameters: json.RawMessage(`{"type":"object","properties":{` +
			`"image":{"type":"string","description":"Container image already present locally, for example python:3.12-slim."},` +
			`"command":{"type":"array","items":{"type":"string"},"description":"Command and arguments. Run directly, never through a host shell."},` +
			`"timeout_seconds":{"type":"integer","minimum":1,"maximum":600,"description":"Wall-clock limit; defaults to the configured sandbox timeout."},` +
			`"memory":{"type":"string","description":"Optional memory limit such as 256m or 1g."},` +
			`"cpus":{"type":"string","description":"Optional CPU limit between 0.1 and 8."},` +
			`"pids":{"type":"integer","minimum":16,"maximum":4096,"description":"Optional PID limit."}` +
			`},"required":["command"]}`),
	}
}

// RequiresApproval implements tools.Tool. The sandbox executes code, so it is
// never auto-approved.
func (t *ExecTool) RequiresApproval() bool { return true }

// ReadOnly implements tools.Tool.
func (t *ExecTool) ReadOnly() bool { return false }

// Preview shows the exact offline invocation and isolation flags without
// starting a container, pulling an image, or copying the workspace.
func (t *ExecTool) Preview(_ context.Context, args json.RawMessage) (tools.Preview, error) {
	spec, err := t.request(args)
	if err != nil {
		return tools.Preview{}, err
	}
	plan, err := BuildPlan(spec)
	if err != nil {
		return tools.Preview{}, err
	}
	return tools.Preview{
		Description: fmt.Sprintf("Sandbox: %s\nIsolation: no network, all capabilities dropped, non-root, read-only root, bounded memory/CPU/PIDs\nTimeout: %s\nWorkspace: disposable copy at /workspace, deleted after the run", plan.Image, spec.Timeout),
		Command:     plan.CommandLine,
		WorkDir:     "/workspace",
	}, nil
}

// request parses and validates model input. It never resolves a backend,
// touches a container client, or copies the workspace.
func (t *ExecTool) request(args json.RawMessage) (Spec, error) {
	var in struct {
		Image          string   `json:"image"`
		Command        []string `json:"command"`
		TimeoutSeconds int      `json:"timeout_seconds"`
		Memory         string   `json:"memory"`
		CPUs           string   `json:"cpus"`
		PIDs           int      `json:"pids"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return Spec{}, fmt.Errorf("invalid sandbox_exec arguments: %w", err)
		}
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if in.TimeoutSeconds > 0 {
		timeout = time.Duration(in.TimeoutSeconds) * time.Second
	}
	image := strings.TrimSpace(in.Image)
	if image == "" {
		image = t.Image
	}
	memory := t.Memory
	if strings.TrimSpace(in.Memory) != "" {
		memory = in.Memory
	}
	cpus := t.CPUs
	if strings.TrimSpace(in.CPUs) != "" {
		cpus = in.CPUs
	}
	pids := t.PIDs
	if in.PIDs > 0 {
		pids = in.PIDs
	}
	spec := Spec{
		Image: image, Workspace: t.WorkspaceRoot, Command: in.Command,
		Memory: memory, CPUs: cpus, PIDs: pids, Timeout: timeout,
		SensitiveMatcher: t.SensitiveMatcher,
	}
	// Validate before creating the engine so a bad request never reaches a
	// container client.
	if _, err := Normalize(spec); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

// Execute implements tools.Tool.
func (t *ExecTool) Execute(ctx context.Context, args json.RawMessage) (tools.Result, error) {
	spec, err := t.request(args)
	if err != nil {
		return tools.Result{}, err
	}
	engine := t.Engine
	if engine == nil {
		engine = NewEngine()
	}
	var stdout, stderr bytes.Buffer
	result, runErr := engine.Run(ctx, spec, &stdout, &stderr)
	// SECURITY: the transcript boundary must cover Data as well as Output, so
	// credential-shaped stdout/stderr is masked before either is built.
	notes := []string{
		"network was disabled and the workspace copy was deleted after the run",
		"output is bounded; treat any captured value as sensitive and never reproduce it",
	}
	stdoutText, stdoutHits := tools.RedactToolOutput(stdout.String())
	stderrText, stderrHits := tools.RedactToolOutput(stderr.String())
	if len(stdoutHits)+len(stderrHits) > 0 {
		notes = append(notes, "credential-shaped output was redacted before it reached the transcript")
	}
	payload := map[string]any{
		"exit_code":    result.ExitCode,
		"timed_out":    result.TimedOut,
		"truncated":    result.Truncated,
		"files_copied": result.FilesCopied,
		"bytes_copied": result.BytesCopied,
		"stdout":       stdoutText,
		"stderr":       stderrText,
		"notes":        notes,
	}
	if result.Backend != "" {
		payload["backend"] = result.Backend
	}
	if result.Image != "" {
		payload["image"] = result.Image
	}
	if len(result.Notes) > 0 {
		payload["copy_notes"] = result.Notes
	}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	toolResult := tools.Result{Executed: result.Backend != "", Output: string(encoded), Data: encoded}
	if runErr != nil {
		toolResult.Error = runErr.Error()
		return toolResult, nil
	}
	if result.ExitCode != 0 {
		toolResult.Error = fmt.Sprintf("sandbox command exited with code %d", result.ExitCode)
	}
	return toolResult, nil
}
