package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mevarx/Skinner/internal/ignore"
)

type fakeRunner struct {
	calls      [][]string
	inspectErr bool
	onRun      func(args []string, stdout, stderr io.Writer) (int, error)
}

func (f *fakeRunner) Run(_ context.Context, _ string, args []string, stdout, stderr io.Writer) (int, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
		if f.inspectErr {
			_, _ = io.WriteString(stderr, "Error: No such image")
			return 1, &ExitError{Code: 1}
		}
		_, _ = io.WriteString(stdout, "sha256:fixture")
		return 0, nil
	}
	if f.onRun != nil {
		return f.onRun(args, stdout, stderr)
	}
	return 0, nil
}

func testEngine(runner *fakeRunner) *Engine {
	return &Engine{
		LookPath: func(name string) (string, error) {
			if name == "docker" {
				return "/usr/bin/docker", nil
			}
			return "", errors.New("not found")
		},
		Runner: runner,
	}
}

func hasArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func argAfter(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func TestBuildPlanEnforcesIsolation(t *testing.T) {
	root := t.TempDir()
	plan, err := BuildPlan(Spec{Image: "alpine:3.20", Workspace: root, Command: []string{"sh", "-c", "id"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--rm", "--pull", "--network", "--cap-drop", "--security-opt", "--read-only",
		"--pids-limit", "--memory", "--memory-swap", "--cpus", "--volume", "--user",
		"--tmpfs", "--log-driver",
	} {
		if !hasArg(plan.Args, want) {
			t.Fatalf("plan is missing %s: %v", want, plan.Args)
		}
	}
	if argAfter(plan.Args, "--network") != "none" ||
		argAfter(plan.Args, "--cap-drop") != "ALL" ||
		argAfter(plan.Args, "--security-opt") != "no-new-privileges" ||
		argAfter(plan.Args, "--pull") != "never" ||
		argAfter(plan.Args, "--user") != "65532:65532" ||
		argAfter(plan.Args, "--pids-limit") != "128" ||
		argAfter(plan.Args, "--memory") != "512m" {
		t.Fatalf("plan weakens an isolation invariant: %v", plan.Args)
	}
	if !strings.HasSuffix(argAfter(plan.Args, "--volume"), ":/workspace:rw") {
		t.Fatalf("plan volume is not the workspace: %v", plan.Args)
	}
	tail := strings.Join(plan.Args[len(plan.Args)-3:], " ")
	if tail != "sh -c id" {
		t.Fatalf("command tail = %q", tail)
	}
	if plan.Backend != BackendDocker || plan.ContainerName == "" {
		t.Fatalf("unexpected plan header: %+v", plan)
	}
	if len(plan.Security) == 0 || len(plan.CommandLine) == 0 {
		t.Fatalf("plan must document its security posture: %+v", plan)
	}

	bad := []Spec{
		{Image: "--privileged", Workspace: root, Command: []string{"id"}},
		{Image: "alpine; rm -rf /", Workspace: root, Command: []string{"id"}},
		{Image: "alpine:3.20", Workspace: root, Command: []string{}},
		{Image: "alpine:3.20", Workspace: root, Command: []string{"id"}, Memory: "9g"},
		{Image: "alpine:3.20", Workspace: root, Command: []string{"id"}, PIDs: 1},
		{Image: "alpine:3.20", Workspace: root, Command: []string{"id"}, CPUs: "0"},
		{Image: "alpine:3.20", Workspace: root, Command: []string{"id"}, Timeout: 11 * time.Minute},
		{Image: "alpine:3.20", Workspace: filepath.Join(root, "missing"), Command: []string{"id"}},
	}
	for _, spec := range bad {
		if _, err := BuildPlan(spec); err == nil {
			t.Fatalf("accepted unsafe spec: %+v", spec)
		}
	}
}

func TestRunCopiesWorkspaceAndCleansUp(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "evidence.txt"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("SECRET=must-not-copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	var copiedWorkspace string
	runner.onRun = func(args []string, stdout, _ io.Writer) (int, error) {
		volume := argAfter(args, "--volume")
		copiedWorkspace = strings.TrimSuffix(volume, ":/workspace:rw")
		data, err := os.ReadFile(filepath.Join(copiedWorkspace, "evidence.txt"))
		if err != nil || string(data) != "fixture" {
			return -1, errors.New("workspace copy is missing its fixture")
		}
		if _, err := os.Stat(filepath.Join(copiedWorkspace, ".env")); !os.IsNotExist(err) {
			return -1, errors.New("sensitive file was copied into the sandbox")
		}
		_, _ = io.WriteString(stdout, "proof")
		return 3, &ExitError{Code: 3}
	}
	engine := testEngine(runner)
	var stdout, stderr bytes.Buffer
	matcher := ignore.NewSensitiveMatcher(ignore.LoadMatcher(root), nil)
	result, err := engine.Run(context.Background(), Spec{Image: "alpine:3.20", Workspace: root, Command: []string{"sh", "-c", "false"}, SensitiveMatcher: matcher}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run returned an infrastructure error for a nonzero exit: %v", err)
	}
	if result.ExitCode != 3 || result.FilesCopied != 1 || result.Backend != BackendDocker {
		t.Fatalf("unexpected result: %+v", result)
	}
	if stdout.String() != "proof" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if copiedWorkspace == "" || copiedWorkspace == root {
		t.Fatalf("the sandbox did not use a disposable copy: %q", copiedWorkspace)
	}
	if _, err := os.Stat(copiedWorkspace); !os.IsNotExist(err) {
		t.Fatalf("disposable workspace was not removed: %v", err)
	}
	if len(runner.calls) < 2 || runner.calls[0][0] != "image" {
		t.Fatalf("expected image inspection before the run: %+v", runner.calls)
	}
	runCall := runner.calls[len(runner.calls)-1]
	if !hasArg(runCall, "--network") || argAfter(runCall, "--network") != "none" {
		t.Fatalf("run lost the network isolation flag: %v", runCall)
	}
}

func TestRunFailsClosedOnMissingImage(t *testing.T) {
	root := t.TempDir()
	runner := &fakeRunner{inspectErr: true}
	engine := testEngine(runner)
	_, err := engine.Run(context.Background(), Spec{Image: "alpine:3.20", Workspace: root, Command: []string{"id"}}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not present locally") {
		t.Fatalf("expected a missing-image refusal, got %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("a missing image must not start a container: %+v", runner.calls)
	}
}

func TestRunCancellationRemovesContainer(t *testing.T) {
	root := t.TempDir()
	runner := &fakeRunner{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner.onRun = func(_ []string, _ io.Writer, _ io.Writer) (int, error) {
		cancel()
		return -1, context.Canceled
	}
	engine := testEngine(runner)
	_, err := engine.Run(ctx, Spec{Image: "alpine:3.20", Workspace: root, Command: []string{"sleep", "10"}}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("expected a cancellation error, got %v", err)
	}
	foundRemove := false
	for _, call := range runner.calls {
		if len(call) >= 2 && call[0] == "rm" && call[1] == "-f" {
			foundRemove = true
		}
	}
	if !foundRemove {
		t.Fatalf("cancellation must force-remove the container: %+v", runner.calls)
	}
}

func TestCheckReportsAvailabilityWithoutPulling(t *testing.T) {
	runner := &fakeRunner{}
	engine := testEngine(runner)
	report := engine.Check(context.Background(), BackendDocker, "alpine:3.20")
	if report.Verdict != "ready" || !report.ImagePresent || report.Backend != BackendDocker {
		t.Fatalf("unexpected ready report: %+v", report)
	}
	if len(runner.calls) != 1 || runner.calls[0][0] != "image" {
		t.Fatalf("check must inspect without running: %+v", runner.calls)
	}

	missing := &fakeRunner{inspectErr: true}
	report = testEngine(missing).Check(context.Background(), BackendDocker, "alpine:3.20")
	if report.Verdict != "unavailable" || report.ImagePresent || len(report.Gaps) == 0 {
		t.Fatalf("unexpected missing-image report: %+v", report)
	}

	noBackend := &Engine{LookPath: func(string) (string, error) { return "", errors.New("absent") }, Runner: runner}
	report = noBackend.Check(context.Background(), BackendAuto, "")
	if report.Verdict != "unavailable" || len(report.Gaps) == 0 {
		t.Fatalf("unexpected no-backend report: %+v", report)
	}
}

func TestCopyWorkspaceBoundsAndSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "one.txt"), []byte("1234567890"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "two.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyWorkspace(root, t.TempDir(), 1, DefaultMaxBytes, nil); !errors.Is(err, ErrWorkspaceTooLarge) {
		t.Fatalf("expected file-count refusal, got %v", err)
	}
	if _, err := copyWorkspace(root, t.TempDir(), DefaultMaxFiles, 5, nil); !errors.Is(err, ErrWorkspaceTooLarge) {
		t.Fatalf("expected byte refusal, got %v", err)
	}

	linkRoot := t.TempDir()
	if err := os.Symlink(filepath.Join(root, "one.txt"), filepath.Join(linkRoot, "link.txt")); err == nil {
		stats, err := copyWorkspace(linkRoot, t.TempDir(), DefaultMaxFiles, DefaultMaxBytes, nil)
		if err != nil || stats.SkippedSymlinks != 1 || stats.Files != 0 {
			t.Fatalf("symlinks must be skipped: %+v, %v", stats, err)
		}
	}
}

func TestCopyWorkspaceSkipsSensitiveAndIgnored(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		".env":           "SECRET=must-not-copy",
		"ignored.txt":    "ignored",
		"keep.txt":       "keep",
		".skinnerignore": "ignored.txt\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	matcher := ignore.NewSensitiveMatcher(ignore.LoadMatcher(root), nil)
	dst := t.TempDir()
	stats, err := copyWorkspace(root, dst, DefaultMaxFiles, DefaultMaxBytes, matcher)
	if err != nil {
		t.Fatal(err)
	}
	if stats.SkippedBlocked < 2 {
		t.Fatalf("expected ignored and sensitive paths to be skipped: %+v", stats)
	}
	for _, name := range []string{".env", "ignored.txt"} {
		if _, err := os.Stat(filepath.Join(dst, name)); !os.IsNotExist(err) {
			t.Fatalf("%s was copied despite the workspace policy: %v", name, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dst, "keep.txt")); err != nil || string(data) != "keep" {
		t.Fatalf("safe file was not copied: %v", err)
	}
}

func TestExecToolRequiresApprovalAndRuns(t *testing.T) {
	root := t.TempDir()
	runner := &fakeRunner{}
	runner.onRun = func(_ []string, stdout, _ io.Writer) (int, error) {
		_, _ = io.WriteString(stdout, "ok")
		return 0, nil
	}
	tool := &ExecTool{Engine: testEngine(runner), WorkspaceRoot: root, Image: "alpine:3.20"}
	if !tool.RequiresApproval() {
		t.Fatal("sandbox_exec must require approval")
	}
	if tool.ReadOnly() {
		t.Fatal("sandbox_exec must not be marked read-only")
	}
	result, err := tool.Execute(context.Background(), json.RawMessage(`{"command":["sh","-c","echo ok"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		ExitCode int    `json:"exit_code"`
		Stdout   string `json:"stdout"`
	}
	if err := json.Unmarshal([]byte(result.Output), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ExitCode != 0 || payload.Stdout != "ok" || result.Error != "" {
		t.Fatalf("unexpected tool result: %+v %+v", payload, result)
	}
	noDefault := &ExecTool{Engine: testEngine(runner), WorkspaceRoot: root}
	if _, err := noDefault.Execute(context.Background(), json.RawMessage(`{"command":["id"]}`)); err == nil {
		t.Fatal("expected a missing-image error")
	}
}

func TestExecToolPreviewIsOfflineAndComplete(t *testing.T) {
	root := t.TempDir()
	tool := &ExecTool{WorkspaceRoot: root, Image: "alpine:3.20"}
	preview, err := tool.Preview(context.Background(), json.RawMessage(`{"command":["sh","-c","id"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--network none", "--cap-drop ALL", "--pull never", "--security-opt no-new-privileges", "alpine:3.20", "/workspace", "sh -c id"} {
		if !strings.Contains(preview.Command, want) {
			t.Fatalf("preview command is missing %q: %s", want, preview.Command)
		}
	}
	if !strings.Contains(preview.Description, "no network") || preview.WorkDir != "/workspace" {
		t.Fatalf("preview does not state its isolation: %+v", preview)
	}
	if _, err := tool.Preview(context.Background(), json.RawMessage(`{"command":[]}`)); err == nil {
		t.Fatal("preview must reject an empty command")
	}
}

func TestExecToolRedactsCapturedSecrets(t *testing.T) {
	root := t.TempDir()
	runner := &fakeRunner{}
	runner.onRun = func(_ []string, stdout, stderr io.Writer) (int, error) {
		_, _ = io.WriteString(stdout, "{\"password\": \"hunter2hunter2\"}\n")
		_, _ = io.WriteString(stderr, "token: ABCDEFGHIJ1234567890\n")
		return 0, nil
	}
	tool := &ExecTool{Engine: testEngine(runner), WorkspaceRoot: root, Image: "alpine:3.20"}
	result, err := tool.Execute(context.Background(), json.RawMessage(`{"command":["sh","-c","dump"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for label, text := range map[string]string{"output": result.Output, "data": string(result.Data)} {
		if strings.Contains(text, "hunter2hunter2") || strings.Contains(text, "ABCDEFGHIJ1234567890") {
			t.Fatalf("%s leaked a captured credential: %s", label, text)
		}
	}
	if !strings.Contains(result.Output, "credential-shaped output was redacted") {
		t.Fatalf("redaction was not disclosed: %s", result.Output)
	}
}

func TestClientEnvDropsApplicationSecrets(t *testing.T) {
	t.Setenv("SKINNER_SANDBOX_TEST_SECRET", "do-not-forward")
	t.Setenv("DOCKER_HOST", "unix:///tmp/docker.sock")
	env := clientEnv()
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "do-not-forward") || strings.Contains(joined, "SKINNER_SANDBOX_TEST_SECRET") {
		t.Fatalf("client environment leaked an application secret: %s", joined)
	}
	if !strings.Contains(joined, "DOCKER_HOST=unix:///tmp/docker.sock") {
		t.Fatalf("client environment dropped DOCKER_HOST: %s", joined)
	}
}

type funcRunner func(ctx context.Context, binary string, args []string, stdout, stderr io.Writer) (int, error)

func (f funcRunner) Run(ctx context.Context, binary string, args []string, stdout, stderr io.Writer) (int, error) {
	return f(ctx, binary, args, stdout, stderr)
}

func TestImageIDPropagationInCheck(t *testing.T) {
	makeEngine := func(inspectOut string, code int) *Engine {
		return &Engine{
			LookPath: func(name string) (string, error) {
				if name == "docker" {
					return "/usr/bin/docker", nil
				}
				return "", errors.New("not found")
			},
			Runner: funcRunner(func(_ context.Context, _ string, args []string, stdout, stderr io.Writer) (int, error) {
				if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
					if code != 0 {
						_, _ = io.WriteString(stderr, "Error: No such image")
						return code, &ExitError{Code: code}
					}
					_, _ = io.WriteString(stdout, inspectOut)
					return 0, nil
				}
				return 0, nil
			}),
		}
	}

	const wantID = "sha256:0123456789abcdef0123456789abcdef"
	ready := makeEngine(wantID+"\r\n", 0).Check(context.Background(), BackendDocker, "alpine:3.20")
	if ready.Verdict != "ready" || !ready.ImagePresent || ready.ImageID != wantID {
		t.Fatalf("unexpected ready report: %+v", ready)
	}
	encoded, err := json.Marshal(ready)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"image_id":"`+wantID+`"`) {
		t.Fatalf("check report json missing image_id: %s", encoded)
	}

	empty := makeEngine("  \n", 0).Check(context.Background(), BackendDocker, "alpine:3.20")
	if empty.Verdict != "ready" || !empty.ImagePresent || empty.ImageID != "" {
		t.Fatalf("expected empty image id when inspect stdout is blank: %+v", empty)
	}
	encoded, err = json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"image_id"`) {
		t.Fatalf("check report json must omit empty image_id: %s", encoded)
	}

	truncated := makeEngine(strings.Repeat("a", 5000), 0).Check(context.Background(), BackendDocker, "alpine:3.20")
	if truncated.ImageID != "" {
		t.Fatalf("truncated inspect output must not record a partial image id: %+v", truncated)
	}

	missing := makeEngine(wantID, 1).Check(context.Background(), BackendDocker, "alpine:3.20")
	if missing.Verdict != "unavailable" || missing.ImagePresent || missing.ImageID != "" {
		t.Fatalf("missing image report must not set image id: %+v", missing)
	}
}

func TestImageIDPropagationInRun(t *testing.T) {
	root := t.TempDir()
	makeEngine := func(inspectOut string) *Engine {
		return &Engine{
			LookPath: func(name string) (string, error) {
				if name == "docker" {
					return "/usr/bin/docker", nil
				}
				return "", errors.New("not found")
			},
			Runner: funcRunner(func(_ context.Context, _ string, args []string, stdout, _ io.Writer) (int, error) {
				if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
					_, _ = io.WriteString(stdout, inspectOut)
					return 0, nil
				}
				return 0, nil
			}),
		}
	}

	const wantID = "sha256:fedcba9876543210fedcba9876543210"
	result, err := makeEngine(wantID+"\n").Run(context.Background(), Spec{Image: "alpine:3.20", Workspace: root, Command: []string{"id"}}, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if result.ImageID != wantID {
		t.Fatalf("result.ImageID = %q, want %q", result.ImageID, wantID)
	}
	foundNote := false
	for _, note := range result.Notes {
		if strings.Contains(note, wantID) {
			foundNote = true
		}
	}
	if !foundNote {
		t.Fatalf("result.Notes missing verified image id note: %v", result.Notes)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"image_id":"`+wantID+`"`) {
		t.Fatalf("result json missing image_id: %s", encoded)
	}

	empty, err := makeEngine("").Run(context.Background(), Spec{Image: "alpine:3.20", Workspace: root, Command: []string{"id"}}, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if empty.ImageID != "" {
		t.Fatalf("expected empty ImageID, got %q", empty.ImageID)
	}
	for _, note := range empty.Notes {
		if strings.Contains(note, "verified local image id") {
			t.Fatalf("unexpected verified image id note when ImageID is empty: %v", empty.Notes)
		}
	}
	encoded, err = json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"image_id"`) {
		t.Fatalf("result json must omit empty image_id: %s", encoded)
	}
}

func TestForceRemoveUsesFreshContextOnCancellation(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rmSawLiveCtx := false
	rmCalled := false
	engine := &Engine{
		LookPath: func(name string) (string, error) {
			if name == "docker" {
				return "/usr/bin/docker", nil
			}
			return "", errors.New("not found")
		},
		Runner: funcRunner(func(callCtx context.Context, _ string, args []string, stdout, _ io.Writer) (int, error) {
			if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
				_, _ = io.WriteString(stdout, "sha256:canceltest\n")
				return 0, nil
			}
			if len(args) >= 2 && args[0] == "rm" && args[1] == "-f" {
				rmCalled = true
				rmSawLiveCtx = callCtx.Err() == nil
				return 0, nil
			}
			cancel()
			return -1, context.Canceled
		}),
	}
	result, err := engine.Run(ctx, Spec{Image: "alpine:3.20", Workspace: root, Command: []string{"sleep", "10"}}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("expected cancellation error, got %v", err)
	}
	if !rmCalled || !rmSawLiveCtx {
		t.Fatalf("forceRemove must run with a fresh non-cancelled context (called=%v live=%v)", rmCalled, rmSawLiveCtx)
	}
	if result.ImageID != "sha256:canceltest" {
		t.Fatalf("cancelled run lost verified ImageID: %+v", result)
	}
}
