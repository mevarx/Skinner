package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mevarx/Skinner/internal/tools"
)

// Runner starts one container-client invocation. Tests inject a fake; the
// default runs the local Docker or Podman CLI with a small allowlisted
// environment. It never uses a shell.
type Runner interface {
	Run(ctx context.Context, binary string, args []string, stdout, stderr io.Writer) (int, error)
}

// ExitError means the backend started and the command exited nonzero. It is a
// result, not an infrastructure failure.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("sandbox command exited with code %d", e.Code)
	}
	return fmt.Sprintf("sandbox command exited with code %d: %v", e.Code, e.Err)
}

func (e *ExitError) Unwrap() error { return e.Err }

type execRunner struct{}

func (execRunner) Run(ctx context.Context, binary string, args []string, stdout, stderr io.Writer) (int, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	tools.ConfigureProcessGroup(cmd)
	cmd.Cancel = func() error { return tools.TerminateProcessGroup(cmd) }
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Env = clientEnv()
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), &ExitError{Code: exitErr.ExitCode(), Err: err}
	}
	return -1, err
}

// clientEnv forwards only what a local Docker or Podman client needs. Proxy
// variables and application secrets never reach the container client.
func clientEnv() []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "USERPROFILE": true, "SystemRoot": true,
		"TEMP": true, "TMP": true, "TMPDIR": true,
		"DOCKER_HOST": true, "DOCKER_CONTEXT": true, "DOCKER_CONFIG": true,
		"XDG_RUNTIME_DIR": true, "XDG_CONFIG_HOME": true,
	}
	var env []string
	for _, item := range os.Environ() {
		key, _, ok := strings.Cut(item, "=")
		if ok && allow[key] {
			env = append(env, item)
		}
	}
	return env
}

// Engine resolves a backend, verifies that the image already exists locally,
// and runs a sandbox command. Nothing is pulled.
type Engine struct {
	LookPath func(string) (string, error)
	Runner   Runner
}

// NewEngine returns the production engine.
func NewEngine() *Engine {
	return &Engine{LookPath: exec.LookPath, Runner: execRunner{}}
}

// Backend is a resolved container client.
type Backend struct {
	Name string
	Path string
}

// ResolveBackend finds an installed Docker or Podman client. It never starts
// the daemon and never pulls an image.
func (e *Engine) ResolveBackend(preferred string) (Backend, error) {
	lookPath := e.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	preferred = strings.ToLower(strings.TrimSpace(preferred))
	if preferred == "" {
		preferred = BackendAuto
	}
	try := func(name string) (Backend, bool) {
		path, err := lookPath(name)
		if err != nil || strings.TrimSpace(path) == "" {
			return Backend{}, false
		}
		return Backend{Name: name, Path: path}, true
	}
	switch preferred {
	case BackendDocker, BackendPodman:
		if backend, ok := try(preferred); ok {
			return backend, nil
		}
		return Backend{}, fmt.Errorf("sandbox backend %q is not installed or not on PATH", preferred)
	case BackendAuto:
		for _, name := range []string{BackendDocker, BackendPodman} {
			if backend, ok := try(name); ok {
				return backend, nil
			}
		}
		return Backend{}, errors.New("no container backend found: install Docker or Podman; images are never pulled automatically")
	default:
		return Backend{}, fmt.Errorf("sandbox backend must be auto, docker, or podman, got %q", preferred)
	}
}

// CheckReport is the offline availability probe. A missing image is not
// fetched; it is reported as an unavailable state with the explicit pull step.
type CheckReport struct {
	Check        string   `json:"check"`
	Verdict      string   `json:"verdict"`
	Backend      string   `json:"backend,omitempty"`
	BackendPath  string   `json:"backend_path,omitempty"`
	Image        string   `json:"image,omitempty"`
	ImageID      string   `json:"image_id,omitempty"`
	ImagePresent bool     `json:"image_present"`
	Gaps         []string `json:"gaps,omitempty"`
	Notes        []string `json:"notes,omitempty"`
}

// Check verifies that a backend exists and, when an image is supplied, that it
// is already stored locally. It never pulls.
func (e *Engine) Check(ctx context.Context, preferred, image string) CheckReport {
	report := CheckReport{Check: "sandbox", Gaps: []string{}}
	backend, err := e.ResolveBackend(preferred)
	if err != nil {
		report.Verdict = "unavailable"
		report.Gaps = append(report.Gaps, err.Error())
		return report
	}
	report.Backend = backend.Name
	report.BackendPath = backend.Path
	report.Image = strings.TrimSpace(image)
	if report.Image == "" {
		report.Verdict = "ready"
		report.Notes = append(report.Notes, "no image requested; image presence was not checked")
		return report
	}
	if !imageRefPattern.MatchString(report.Image) {
		report.Verdict = "unavailable"
		report.Gaps = append(report.Gaps, "image reference contains unsupported characters")
		return report
	}
	imageID, err := e.imagePresent(ctx, backend, report.Image)
	if err != nil {
		report.Verdict = "unavailable"
		report.Gaps = append(report.Gaps, err.Error())
		report.Notes = append(report.Notes, "pull the image explicitly outside Skinner; the sandbox never pulls")
		return report
	}
	report.ImageID = imageID
	report.ImagePresent = true
	report.Verdict = "ready"
	report.Notes = append(report.Notes, "command execution still requires explicit approval and a disposable workspace copy")
	return report
}

func (e *Engine) imagePresent(ctx context.Context, backend Backend, image string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	runner := e.Runner
	if runner == nil {
		runner = execRunner{}
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stdout := &cappedBuffer{limit: 4096}
	stderr := &cappedBuffer{limit: 4096}
	code, err := runner.Run(checkCtx, backend.Path, []string{"image", "inspect", "--format", "{{.Id}}", image}, stdout, stderr)
	if checkCtx.Err() == context.DeadlineExceeded {
		return "", errors.New("image check timed out; the local container service may be unavailable")
	}
	if checkCtx.Err() != nil {
		return "", checkCtx.Err()
	}
	if err != nil && code < 0 {
		return "", fmt.Errorf("container backend could not inspect the image: %v", err)
	}
	if code != 0 {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		if detail == "" {
			detail = "not present locally"
		}
		return "", fmt.Errorf("image %q is not present locally (%s)", image, truncateText(detail, 200))
	}
	if stdout.truncated {
		return "", nil
	}
	return strings.TrimSpace(stdout.String()), nil
}

// Result describes a completed sandbox run. Command output is streamed to the
// caller's writers and is not retained here.
type Result struct {
	Check             string   `json:"check"`
	Backend           string   `json:"backend"`
	Image             string   `json:"image"`
	ImageID           string   `json:"image_id,omitempty"`
	ExitCode          int      `json:"exit_code"`
	TimedOut          bool     `json:"timed_out,omitempty"`
	Truncated         bool     `json:"truncated,omitempty"`
	FilesCopied       int      `json:"files_copied"`
	BytesCopied       int64    `json:"bytes_copied"`
	SkippedSymlinks   int      `json:"skipped_symlinks,omitempty"`
	SkippedLargeFiles int      `json:"skipped_large_files,omitempty"`
	SkippedBlocked    int      `json:"skipped_blocked,omitempty"`
	Notes             []string `json:"notes,omitempty"`
}

// Run executes one command in a fresh container over a disposable workspace
// copy. It fails closed when the backend or image is unavailable.
func (e *Engine) Run(ctx context.Context, spec Spec, stdout, stderr io.Writer) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	normalized, err := Normalize(spec)
	if err != nil {
		return Result{}, err
	}
	backend, err := e.ResolveBackend(normalized.Backend)
	if err != nil {
		return Result{}, err
	}
	imageID, err := e.imagePresent(ctx, backend, normalized.Image)
	if err != nil {
		return Result{}, err
	}
	tempRoot, err := os.MkdirTemp("", "skinner-sandbox-")
	if err != nil {
		return Result{}, fmt.Errorf("create disposable sandbox directory: %w", err)
	}
	defer os.RemoveAll(tempRoot)
	workspace := filepath.Join(tempRoot, "workspace")
	stats, err := copyWorkspace(normalized.Workspace, workspace, DefaultMaxFiles, DefaultMaxBytes, normalized.SensitiveMatcher)
	if err != nil {
		return Result{}, err
	}
	name, err := containerName()
	if err != nil {
		return Result{}, err
	}
	args := runArgs(normalized, name, workspace)
	runCtx, cancel := context.WithTimeout(ctx, normalized.Timeout)
	defer cancel()
	outWriter := &limitWriter{dst: stdout, limit: normalized.MaxOutputBytes}
	errWriter := &limitWriter{dst: stderr, limit: normalized.MaxOutputBytes}
	code, runErr := e.runner().Run(runCtx, backend.Path, args, outWriter, errWriter)
	result := Result{
		Check: "sandbox-run", Backend: backend.Name, Image: normalized.Image, ImageID: imageID,
		ExitCode: code, Truncated: outWriter.truncated || errWriter.truncated,
		FilesCopied: stats.Files, BytesCopied: stats.Bytes,
		SkippedSymlinks: stats.SkippedSymlinks, SkippedLargeFiles: stats.SkippedLargeFiles,
		SkippedBlocked: stats.SkippedBlocked,
	}
	if imageID != "" {
		result.Notes = append(result.Notes, fmt.Sprintf("verified local image id %s", imageID))
	}
	if stats.SkippedSymlinks > 0 {
		result.Notes = append(result.Notes, "symlinks were not copied; the sandbox workspace is incomplete for symlinked paths")
	}
	if stats.SkippedLargeFiles > 0 {
		result.Notes = append(result.Notes, "files larger than 16 MiB were not copied; the sandbox workspace is partial")
	}
	if stats.SkippedBlocked > 0 {
		result.Notes = append(result.Notes, "paths blocked by workspace ignore or sensitive-file rules were not copied; the sandbox workspace is partial")
	}
	if runCtx.Err() == context.DeadlineExceeded {
		e.forceRemove(backend.Path, name)
		result.TimedOut = true
		result.ExitCode = -1
		return result, fmt.Errorf("sandbox command exceeded its %s timeout; container %s was removed", normalized.Timeout, name)
	}
	if runCtx.Err() == context.Canceled {
		e.forceRemove(backend.Path, name)
		result.ExitCode = -1
		return result, errors.New("sandbox command was cancelled; container was removed")
	}
	var exitErr *ExitError
	if errors.As(runErr, &exitErr) {
		result.ExitCode = exitErr.Code
		return result, nil
	}
	if runErr != nil {
		result.ExitCode = -1
		return result, fmt.Errorf("sandbox backend failed: %w", runErr)
	}
	return result, nil
}

func (e *Engine) runner() Runner {
	if e.Runner != nil {
		return e.Runner
	}
	return execRunner{}
}

func (e *Engine) forceRemove(binary, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = e.runner().Run(ctx, binary, []string{"rm", "-f", name}, io.Discard, io.Discard)
}

type limitWriter struct {
	dst       io.Writer
	limit     int
	written   int
	truncated bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.dst == nil {
		return len(p), nil
	}
	original := len(p)
	if w.written >= w.limit {
		w.truncated = true
		return original, nil
	}
	if remaining := w.limit - w.written; len(p) > remaining {
		p = p[:remaining]
		w.truncated = true
	}
	n, err := w.dst.Write(p)
	w.written += n
	if err != nil {
		return n, err
	}
	return original, nil
}

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	if b.buf.Len() >= b.limit {
		b.truncated = true
		return original, nil
	}
	if remaining := b.limit - b.buf.Len(); len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	if _, err := b.buf.Write(p); err != nil {
		return 0, err
	}
	return original, nil
}

func (b *cappedBuffer) String() string {
	if !b.truncated {
		return b.buf.String()
	}
	return b.buf.String() + "…"
}

func truncateText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return text[:limit] + "…"
}
