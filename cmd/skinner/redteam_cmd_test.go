package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mevarx/Skinner/internal/agent"
	"github.com/mevarx/Skinner/internal/redteam"
	"github.com/mevarx/Skinner/internal/tools"
)

func runRedTeamFixture(t *testing.T, args []string, evidence string) (string, error) {
	t.Helper()
	cmd := newRootCommand()
	var out strings.Builder
	cmd.SetArgs(append([]string{"redteam"}, args...))
	cmd.SetIn(strings.NewReader(evidence))
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	return out.String(), err
}

func TestRedTeamCLI(t *testing.T) {
	out, err := runRedTeamFixture(t, []string{"recon"}, "GET https://api.example.com:8443/admin 200\ncontact ops@example.com\n")
	if err != nil || !strings.Contains(out, `"recon-admin-surface"`) || !strings.Contains(out, `"8443"`) {
		t.Fatalf("recon failed: %v, %s", err, out)
	}

	out, err = runRedTeamFixture(t, []string{"surface"}, "FROM alpine:latest\nUSER root\n")
	if err != nil || !strings.Contains(out, `"surface-unpinned-base"`) || !strings.Contains(out, `"surface-root-process"`) {
		t.Fatalf("surface failed: %v, %s", err, out)
	}

	var events strings.Builder
	for range 20 {
		events.WriteString(`{"type":"tool_result","tool":"shell_exec"}` + "\n")
	}
	out, err = runRedTeamFixture(t, []string{"opsec"}, events.String())
	if err != nil || !strings.Contains(out, `"opsec-same-tool-loop"`) {
		t.Fatalf("opsec failed: %v, %s", err, out)
	}

	out, err = runRedTeamFixture(t, []string{"plan"}, "T1611 then T1016")
	if err != nil || !strings.Contains(out, `"plan-step-01"`) || !strings.Contains(out, `"T1016"`) {
		t.Fatalf("plan failed: %v, %s", err, out)
	}

	out, err = runRedTeamFixture(t, []string{"agents"}, "")
	if err != nil {
		t.Fatalf("agents failed: %v", err)
	}
	var agents []struct{ Name string }
	if err := json.Unmarshal([]byte(out), &agents); err != nil || len(agents) != 10 {
		t.Fatalf("expected 10 agents, got %v (%v)", out, err)
	}

	out, err = runRedTeamFixture(t, []string{"phish"}, "Host: portal.example.test\n<form action=\"https://collect.example.test/x\"><input type=\"password\"></form>\n")
	if err != nil || !strings.Contains(out, `"phish-credential-form"`) || !strings.Contains(out, `"T1056.003"`) {
		t.Fatalf("phish failed: %v, %s", err, out)
	}

	out, err = runRedTeamFixture(t, []string{"delegation"}, "")
	if err != nil || !strings.Contains(out, "ROLE") || !strings.Contains(out, "redteam_kit") || !strings.Contains(out, "\"role\":\"creds\"") {
		t.Fatalf("delegation failed: %v, %s", err, out)
	}

	out, err = runRedTeamFixture(t, []string{"agent", "surface"}, "")
	if err != nil || !strings.Contains(out, "Configuration attack-path auditor") || !strings.Contains(out, "skinner --persona surface") {
		t.Fatalf("agent failed: %v, %s", err, out)
	}
	if _, err = runRedTeamFixture(t, []string{"agent", "nope"}, ""); err == nil || !strings.Contains(err.Error(), "unknown red-team agent") {
		t.Fatalf("expected unknown agent error, got %v", err)
	}

	out, err = runRedTeamFixture(t, []string{"mcp"}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n")
	if err != nil || !strings.Contains(out, "redteam_surface") || !strings.Contains(out, "redteam_agents") {
		t.Fatalf("mcp failed: %v, %s", err, out)
	}
}

func TestApplyRedTeamPersona(t *testing.T) {
	registry := tools.NewRegistry()
	if err := redteam.RegisterTools(registry, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	loop := agent.NewAgentLoop(nil, agent.NewSession("test-model"), registry, nil)
	if err := applyRedTeamPersona(loop, "recon"); err != nil {
		t.Fatalf("apply persona: %v", err)
	}
	if !strings.Contains(loop.Persona, "recon agent") || !strings.Contains(loop.Persona, "Work offline") {
		t.Fatalf("persona not installed: %.80s", loop.Persona)
	}
	if len(loop.WorkerPersonas) != 10 || loop.WorkerPersonas["scribe"] == "" || loop.WorkerPersonas["phishing"] == "" {
		t.Fatalf("worker personas not wired: %+v", len(loop.WorkerPersonas))
	}
	if err := applyRedTeamPersona(loop, "unknown"); err == nil {
		t.Fatal("expected an error for an unknown agent")
	}

	plain := agent.NewAgentLoop(nil, agent.NewSession("test-model"), registry, nil)
	if err := applyRedTeamPersona(plain, ""); err != nil {
		t.Fatal(err)
	}
	if plain.Persona != "" || len(plain.WorkerPersonas) != 10 {
		t.Fatal("an empty persona must leave the default prompt and still map worker roles")
	}
}

func TestRedTeamToolNamesInRootRegistry(t *testing.T) {
	registry := tools.NewRegistry()
	if err := redteam.RegisterTools(registry, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	loop := agent.NewAgentLoop(nil, agent.NewSession("test-model"), registry, nil)
	for _, name := range []string{"redteam_recon", "redteam_surface", "redteam_sigma", "redteam_yara", "redteam_opsec", "redteam_plan", "redteam_phish", "redteam_detect", "redteam_kit", "redteam_arsenal", "redteam_creds", "redteam_agents"} {
		if loop.ToolRegistry.Get(name) == nil {
			t.Fatalf("agent cannot call %q", name)
		}
	}
}
