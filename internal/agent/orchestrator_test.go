package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mevarx/Skinner/internal/provider"
	"github.com/mevarx/Skinner/internal/redteam"
	"github.com/mevarx/Skinner/internal/tools"
)

type orchCall struct {
	model string
	tools []string
}

type orchMockProvider struct {
	name  string
	mu    sync.Mutex
	calls []orchCall
	reply func(callIdx int, model string, history []provider.Message, toolSpecs []provider.ToolSpec) []provider.StreamChunk
}

func (p *orchMockProvider) Name() string { return p.name }

func (p *orchMockProvider) Models(context.Context) ([]string, error) {
	return []string{p.name + "-default"}, nil
}

func (p *orchMockProvider) Stream(_ context.Context, model string, history []provider.Message, toolSpecs []provider.ToolSpec) (<-chan provider.StreamChunk, error) {
	toolNames := make([]string, 0, len(toolSpecs))
	for _, ts := range toolSpecs {
		toolNames = append(toolNames, ts.Name)
	}
	p.mu.Lock()
	idx := len(p.calls)
	p.calls = append(p.calls, orchCall{model: model, tools: toolNames})
	p.mu.Unlock()

	chunks := p.reply(idx, model, history, toolSpecs)
	ch := make(chan provider.StreamChunk, len(chunks)+1)
	for _, c := range chunks {
		ch <- c
	}
	close(ch)
	return ch, nil
}

type orchProbeTool struct{}

func (t *orchProbeTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "orch_probe",
		Description: "Read-only test probe tool",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
	}
}

func (t *orchProbeTool) RequiresApproval() bool { return false }

func (t *orchProbeTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	return tools.Result{Output: "probe:" + strings.TrimSpace(string(args))}, nil
}

func TestOrchestrationDelegatesToSeparateSubagentProviderAndEmitsUpdates(t *testing.T) {
	reg := provider.NewRegistry()

	opus := &orchMockProvider{
		name: "mock-opus",
		reply: func(idx int, _ string, history []provider.Message, _ []provider.ToolSpec) []provider.StreamChunk {
			switch idx {
			case 0:
				return []provider.StreamChunk{
					{
						ToolCalls: []provider.ToolCall{
							{
								ID:   "tc_single",
								Name: "delegate_subagent",
								Args: json.RawMessage(`{"role":"scanner","task":"scan repo files","mode":"readonly"}`),
							},
							{
								ID:   "tc_parallel",
								Name: "delegate_parallel",
								Args: json.RawMessage(`{"tasks":[{"role":"worker-a","task":"task A"},{"role":"worker-b","task":"task B"}]}`),
							},
						},
					},
					{Done: true},
				}
			default:
				last := history[len(history)-1].Content
				return []provider.StreamChunk{
					{Delta: "Synthesized from workers: " + fmt.Sprintf("%d", len(last))},
					{Done: true},
				}
			}
		},
	}

	deepseek := &orchMockProvider{
		name: "mock-deepseek",
		reply: func(_ int, _ string, history []provider.Message, _ []provider.ToolSpec) []provider.StreamChunk {
			// If tool result already arrived in this subagent session, finish with summary.
			last := history[len(history)-1]
			if last.Role == "tool" {
				return []provider.StreamChunk{
					{Delta: "worker done (" + last.Content + ")"},
					{Done: true},
				}
			}
			// First subagent turn runs the read-only probe tool.
			return []provider.StreamChunk{
				{
					Delta: "checking...",
					ToolCalls: []provider.ToolCall{
						{
							ID:   "sub_tc_1",
							Name: "orch_probe",
							Args: json.RawMessage(`{"q":` + fmt.Sprintf("%q", last.Content) + `}`),
						},
					},
				},
				{Done: true},
			}
		},
	}

	reg.Register(opus)
	reg.Register(deepseek)
	_ = reg.Switch("mock-opus")

	toolReg := tools.NewRegistry()
	if err := toolReg.Register(&orchProbeTool{}); err != nil {
		t.Fatalf("Register probe tool: %v", err)
	}

	sess := NewSession("claude-opus-test")
	sess.SetProvider("mock-opus")

	var evMu sync.Mutex
	var events []LoopEvent

	loop := NewAgentLoop(reg, sess, toolReg, tools.NewApprovalGate())
	loop.ContextManager = NewContextManager(0)
	loop.WorkspaceRoot = t.TempDir()
	loop.Observe = func(ev LoopEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	}
	loop.SetOrchestration(OrchestrationConfig{
		Enabled:              true,
		OrchestratorProvider: "mock-opus",
		OrchestratorModel:    "claude-opus-test",
		SubagentProvider:     "mock-deepseek",
		SubagentModel:        "deepseek-coder-test",
		MaxConcurrent:        2,
	})

	if err := loop.RunTurn(context.Background(), "Inspect everything"); err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}

	opus.mu.Lock()
	opusCalls := append([]orchCall(nil), opus.calls...)
	opus.mu.Unlock()
	if len(opusCalls) != 2 {
		t.Fatalf("expected 2 orchestrator rounds, got %d", len(opusCalls))
	}
	for _, c := range opusCalls {
		if c.model != "claude-opus-test" {
			t.Errorf("orchestrator call model = %q, want claude-opus-test", c.model)
		}
	}

	deepseek.mu.Lock()
	subCalls := append([]orchCall(nil), deepseek.calls...)
	deepseek.mu.Unlock()
	if len(subCalls) == 0 {
		t.Fatal("expected subagents to hit mock-deepseek provider")
	}
	for _, c := range subCalls {
		if c.model != "deepseek-coder-test" {
			t.Errorf("subagent model = %q, want deepseek-coder-test", c.model)
		}
		for _, tn := range c.tools {
			if tn == "delegate_subagent" || tn == "delegate_parallel" {
				t.Errorf("child subagent tool registry leaked delegation tool %q", tn)
			}
		}
	}

	seenStatus := map[SubagentStatus]bool{}
	seenIDs := map[string]bool{}
	evMu.Lock()
	for _, ev := range events {
		if ev.Kind == EventSubagentUpdate && ev.Subagent != nil {
			seenStatus[ev.Subagent.Status] = true
			seenIDs[ev.Subagent.ID] = true
		}
	}
	evMu.Unlock()

	if len(seenIDs) != 3 {
		t.Fatalf("expected 3 distinct subagents (1 single + 2 parallel), got %d (%v)", len(seenIDs), seenIDs)
	}
	for _, want := range []SubagentStatus{SubagentThinking, SubagentWorking, SubagentTool, SubagentDone} {
		if !seenStatus[want] {
			t.Errorf("missing SubagentStatus %q in observed EventSubagentUpdate events", want)
		}
	}
}

func TestHandleProviderCommandSwitchesProviderModelAndKeepsHistory(t *testing.T) {
	reg := provider.NewRegistry()
	reg.Register(&orchMockProvider{name: "prov-a"})
	reg.Register(&orchMockProvider{name: "prov-b"})
	_ = reg.Switch("prov-a")

	sess := NewSession("model-a")
	sess.SetProvider("prov-a")
	sess.AddMessage(provider.Message{Role: "system", Content: "initial system prompt"})
	sess.AddMessage(provider.Message{Role: "user", Content: "preserve this history"})

	res := HandleCommand(context.Background(), CommandContext{
		Session:        sess,
		Registry:       reg,
		ContextManager: NewContextManager(0),
		WorkspaceRoot:  t.TempDir(),
	}, "/provider prov-b explicit-model-b")

	if !res.Handled || res.Error != nil {
		t.Fatalf("HandleCommand /provider failed: %+v", res)
	}
	if reg.ActiveName() != "prov-b" {
		t.Fatalf("ActiveName = %q, want prov-b", reg.ActiveName())
	}
	if sess.Provider() != "prov-b" || sess.Model() != "explicit-model-b" {
		t.Fatalf("session = (%q, %q), want (prov-b, explicit-model-b)", sess.Provider(), sess.Model())
	}
	msgs := sess.messages
	if len(msgs) != 2 || msgs[1].Content != "preserve this history" {
		t.Fatalf("prior conversation messages were lost or corrupted: %+v", msgs)
	}
	if !strings.Contains(msgs[0].Content, "explicit-model-b") {
		t.Fatalf("system prompt was not rebuilt with new model: %q", msgs[0].Content)
	}
}

// TestDelegateParallelAppliesRedTeamPersonasAndAnalyzers exercises the real
// delegation path: two read_only workers are started from one tool call, each
// resolves its role through WorkerPersonas, receives the role's analyzers, and
// runs them against the workspace. Only the model is mocked.
func TestDelegateParallelAppliesRedTeamPersonasAndAnalyzers(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "core"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "core", "proxy.go"), []byte("package core\n\n// httputil.NewSingleHostReverseProxy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	reg := provider.NewRegistry()
	var orchSystem string
	orchestrator := &orchMockProvider{
		name: "mock-orchestrator",
		reply: func(idx int, _ string, history []provider.Message, _ []provider.ToolSpec) []provider.StreamChunk {
			if idx == 0 {
				orchSystem = history[0].Content
				return []provider.StreamChunk{
					{ToolCalls: []provider.ToolCall{{
						ID:   "tc_parallel",
						Name: "delegate_parallel",
						Args: json.RawMessage(`{"tasks":[{"role":"kit","task":"Profile the tree.","mode":"read_only"},{"role":"creds","task":"Triage the capture.","mode":"read_only"}]}`),
					}}},
					{Done: true},
				}
			}
			return []provider.StreamChunk{{Delta: "both workers reported"}, {Done: true}}
		},
	}

	type workerSeen struct {
		persona string
		tools   []string
		result  string
	}
	seen := map[string]*workerSeen{}
	var mu sync.Mutex

	workerProvider := &orchMockProvider{
		name: "mock-worker",
		reply: func(_ int, _ string, history []provider.Message, specs []provider.ToolSpec) []provider.StreamChunk {
			system := history[0].Content
			role := "kit"
			if strings.Contains(system, "credential-exposure agent") {
				role = "creds"
			}
			names := make([]string, 0, len(specs))
			for _, spec := range specs {
				names = append(names, spec.Name)
			}
			last := history[len(history)-1]

			mu.Lock()
			w := seen[role]
			if w == nil {
				w = &workerSeen{persona: system, tools: names}
				seen[role] = w
			}
			if last.Role == "tool" {
				w.result = last.Content
				mu.Unlock()
				return []provider.StreamChunk{{Delta: role + " done"}, {Done: true}}
			}
			mu.Unlock()

			if role == "kit" {
				return []provider.StreamChunk{
					{ToolCalls: []provider.ToolCall{{ID: "kit1", Name: "redteam_kit", Args: json.RawMessage(`{"path":"."}`)}}},
					{Done: true},
				}
			}
			return []provider.StreamChunk{
				{ToolCalls: []provider.ToolCall{{ID: "creds1", Name: "redteam_creds", Args: json.RawMessage(`{"evidence":"Authorization: Bearer 4b9f2a7c8d1e6f30"}`)}}},
				{Done: true},
			}
		},
	}

	reg.Register(orchestrator)
	reg.Register(workerProvider)
	_ = reg.Switch("mock-orchestrator")

	toolReg := tools.NewRegistry()
	if err := redteam.RegisterTools(toolReg, root); err != nil {
		t.Fatal(err)
	}

	sess := NewSession("orchestrator-test")
	sess.SetProvider("mock-orchestrator")

	loop := NewAgentLoop(reg, sess, toolReg, tools.NewApprovalGate())
	loop.ContextManager = NewContextManager(0)
	loop.WorkspaceRoot = root
	loop.WorkerPersonas = redteam.PersonaMap()
	loop.WorkerRoleTools = redteam.RoleToolMap()
	loop.WorkerRoleOrder = redteam.Chain()
	loop.SetOrchestration(OrchestrationConfig{
		Enabled:              true,
		OrchestratorProvider: "mock-orchestrator",
		OrchestratorModel:    "orchestrator-test",
		SubagentProvider:     "mock-worker",
		SubagentModel:        "worker-test",
		MaxConcurrent:        2,
	})

	if err := loop.RunTurn(context.Background(), "Profile and triage the capture"); err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	kit := seen["kit"]
	creds := seen["creds"]
	if kit == nil || creds == nil {
		t.Fatalf("expected a kit and a creds worker, got %v", seen)
	}

	if !strings.Contains(kit.persona, "kit-profiling agent") {
		t.Errorf("kit worker did not receive its persona:\n%s", kit.persona)
	}
	if !strings.Contains(creds.persona, "credential-exposure agent") {
		t.Errorf("creds worker did not receive its persona:\n%s", creds.persona)
	}
	for role, w := range map[string]*workerSeen{"kit": kit, "creds": creds} {
		if !containsString(w.tools, "redteam_"+role) {
			t.Errorf("%s worker tools missing redteam_%s: %v", role, role, w.tools)
		}
		if containsString(w.tools, "delegate_parallel") || containsString(w.tools, "delegate_subagent") {
			t.Errorf("%s worker leaked a delegation tool: %v", role, w.tools)
		}
	}
	if !strings.Contains(kit.result, "kit-relay") {
		t.Errorf("kit worker did not execute redteam_kit: %q", kit.result)
	}
	if !strings.Contains(creds.result, "creds-bearer-token") {
		t.Errorf("creds worker did not execute redteam_creds: %q", creds.result)
	}
	if strings.Contains(creds.result, "4b9f2a7c8d1e6f30") {
		t.Errorf("creds worker echoed the captured secret: %q", creds.result)
	}
	if containsString(kit.tools, "redteam_creds") || containsString(kit.tools, "redteam_surface") {
		t.Errorf("kit worker was not scoped to its bound analyzers: %v", kit.tools)
	}
	if containsString(creds.tools, "redteam_kit") || containsString(creds.tools, "redteam_codescan") {
		t.Errorf("creds worker was not scoped to its bound analyzers: %v", creds.tools)
	}
	if containsString(kit.tools, "redteam_handoff") || containsString(creds.tools, "redteam_handoff") {
		t.Errorf("delegated workers must not receive the handoff builder: kit=%v creds=%v", kit.tools, creds.tools)
	}
	if !strings.Contains(orchSystem, "Red-Team Delegation Protocol") || !strings.Contains(orchSystem, "recon -> surface") {
		t.Errorf("orchestrator prompt is missing the red-team delegation protocol: %s", orchSystem)
	}
}

func TestRunSubagentIsolatedNilToolRegistryFailsCleanly(t *testing.T) {
	p := &orchMockProvider{
		name: "p",
		reply: func(_ int, _ string, _ []provider.Message, _ []provider.ToolSpec) []provider.StreamChunk {
			return []provider.StreamChunk{{Delta: "ok"}, {Done: true}}
		},
	}
	reg := provider.NewRegistry()
	reg.Register(p)
	sess := NewSession("m")
	loop := NewAgentLoop(reg, sess, nil, nil)
	loop.WorkspaceRoot = t.TempDir()
	loop.WorkerSettings.Isolated = true
	loop.SetOrchestration(OrchestrationConfig{Enabled: true, SubagentProvider: "p", SubagentModel: "m"})

	results := loop.runWorkers(context.Background(), []subagentRequest{{
		Role: "worker",
		Task: "edit something",
		Mode: "full",
	}})
	if len(results) != 1 || results[0].Status == SubagentDone || results[0].Failure == "" {
		t.Fatalf("expected clean failure when ToolRegistry is nil, got %+v", results)
	}
}

func TestBuildReadOnlyWorkerRegistryScopesRosterRoles(t *testing.T) {
	toolReg := tools.NewRegistry()
	if err := redteam.RegisterTools(toolReg, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []*trackedTool{
		{name: "custom_read", readOnly: true},
		{name: "custom_write", readOnly: false},
	} {
		if err := toolReg.Register(tool); err != nil {
			t.Fatal(err)
		}
	}
	loop := NewAgentLoop(nil, NewSession("role-scope"), toolReg, nil)
	loop.WorkerRoleTools = redteam.RoleToolMap()

	kit := loop.buildReadOnlyWorkerRegistry("kit")
	for _, keep := range []string{"redteam_kit", "redteam_codescan", "redteam_plan", "custom_read"} {
		if kit.Get(keep) == nil {
			t.Errorf("kit worker lost %q", keep)
		}
	}
	for _, drop := range []string{"redteam_recon", "redteam_creds", "redteam_surface", "redteam_pipeline", "redteam_handoff", "redteam_agents", "custom_write"} {
		if kit.Get(drop) != nil {
			t.Errorf("kit worker must not see %q", drop)
		}
	}

	scribe := loop.buildReadOnlyWorkerRegistry("SCRIBE")
	if scribe.Get("redteam_pipeline") == nil {
		t.Errorf("scribe worker should keep redteam_pipeline")
	}
	if scribe.Get("redteam_kit") != nil || scribe.Get("redteam_handoff") != nil {
		t.Errorf("scribe worker should not see kit or handoff tools: %v", scribe.List())
	}

	unscoped := loop.buildReadOnlyWorkerRegistry("reviewer")
	for _, keep := range []string{"redteam_kit", "redteam_creds", "redteam_pipeline", "custom_read"} {
		if unscoped.Get(keep) == nil {
			t.Errorf("non-roster worker lost %q", keep)
		}
	}
	if unscoped.Get("redteam_handoff") != nil || unscoped.Get("custom_write") != nil {
		t.Errorf("non-roster worker must not see handoff or mutating tools: %v", unscoped.List())
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
