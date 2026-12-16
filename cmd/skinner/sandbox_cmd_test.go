package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func runSandboxFixture(t *testing.T, args []string) (string, error) {
	t.Helper()
	cmd := newRootCommand()
	var out strings.Builder
	cmd.SetArgs(append([]string{"sandbox"}, args...))
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	return out.String(), err
}

func TestSandboxPlanCommand(t *testing.T) {
	root := t.TempDir()
	out, err := runSandboxFixture(t, []string{"plan", "--image", "alpine:3.20", "--workspace", root, "--", "sh", "-c", "id"})
	if err != nil {
		t.Fatalf("sandbox plan failed: %v, %s", err, out)
	}
	var plan struct {
		Backend string   `json:"backend"`
		Image   string   `json:"image"`
		Args    []string `json:"args"`
		Command []string `json:"command"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatalf("plan is not JSON: %v\n%s", err, out)
	}
	joined := strings.Join(plan.Args, " ")
	for _, want := range []string{"--network none", "--cap-drop ALL", "--security-opt no-new-privileges", "--pull never", "--read-only", "--user 65532:65532"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("plan is missing %q: %s", want, joined)
		}
	}
	if plan.Image != "alpine:3.20" || strings.Join(plan.Command, " ") != "sh -c id" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	if _, err := runSandboxFixture(t, []string{"plan", "--image", "--privileged", "--workspace", root, "--", "id"}); err == nil {
		t.Fatal("an image that looks like a flag must be refused")
	}
	if _, err := runSandboxFixture(t, []string{"plan", "--workspace", root, "--", "id"}); err == nil {
		t.Fatal("plan without an image must fail")
	}
}

func TestSandboxRunRequiresApproval(t *testing.T) {
	root := t.TempDir()
	out, err := runSandboxFixture(t, []string{"run", "--image", "alpine:3.20", "--workspace", root, "--", "true"})
	if err == nil || !strings.Contains(err.Error(), "--approve") {
		t.Fatalf("expected an approval refusal, got %v (%s)", err, out)
	}
}

func TestSandboxCheckReportsUnavailableBackend(t *testing.T) {
	out, err := runSandboxFixture(t, []string{"check", "--backend", "not-a-backend"})
	if err == nil || !strings.Contains(out, `"verdict": "unavailable"`) {
		t.Fatalf("expected an unavailable report, got %v (%s)", err, out)
	}
}
