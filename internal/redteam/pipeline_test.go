package redteam

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildPipelineMapsReadyObjectivesAndParallelPayload(t *testing.T) {
	opplan := `{
		"engagement": "lab-pipeline",
		"objectives": [
			{"id":"OBJ-1","phase":"recon","workflow_stage":"scope","title":"Map passive surface","acceptance_criteria":["surface recorded"],"priority":1,"status":"pending"},
			{"id":"OBJ-2","phase":"post-exploit","workflow_stage":"surface","title":"Audit container config","acceptance_criteria":["escape paths listed"],"priority":2,"status":"pending"},
			{"id":"OBJ-3","phase":"c2","title":"Validate egress policy","acceptance_criteria":["rollback defined"],"priority":3,"status":"pending","owner":"opsec"},
			{"id":"OBJ-4","phase":"initial-access","workflow_stage":"phish","title":"Triage captured login page","acceptance_criteria":["containment ordered"],"priority":4,"status":"pending"},
			{"id":"OBJ-5","phase":"exfiltration","title":"Deferred objective","acceptance_criteria":["lab proof"],"priority":5,"status":"pending"}
		]
	}`

	plan := BuildPipeline(strings.NewReader(opplan), PipelineOptions{MaxParallel: 3})
	if plan.Check != "pipeline" || plan.Verdict != "actionable" {
		t.Fatalf("unexpected plan verdict: %+v", plan)
	}
	if len(plan.DelegationTasks) != 3 {
		t.Fatalf("expected delegation tasks capped at 3, got %d: %+v", len(plan.DelegationTasks), plan.DelegationTasks)
	}
	if plan.DelegationTasks[0].Role != "recon" || plan.DelegationTasks[0].Mode != "read_only" {
		t.Fatalf("expected OBJ-1 mapped to recon read_only, got %+v", plan.DelegationTasks[0])
	}
	if plan.DelegationTasks[1].Role != "surface" {
		t.Fatalf("expected OBJ-2 mapped to surface, got %+v", plan.DelegationTasks[1])
	}
	if plan.DelegationTasks[2].Role != "opsec" {
		t.Fatalf("expected OBJ-3 explicit owner override to opsec, got %+v", plan.DelegationTasks[2])
	}
	if plan.ScribeReady || plan.ScribeTask != nil {
		t.Fatalf("scribe must not be ready while objectives are pending: %+v", plan)
	}

	rawTasks, ok := plan.DelegateParallelPayload["tasks"].([]map[string]any)
	if !ok || len(rawTasks) != 3 {
		t.Fatalf("unexpected delegate_parallel_payload: %#v", plan.DelegateParallelPayload)
	}
	for _, entry := range rawTasks {
		if entry["mode"] != "read_only" || entry["role"] == "" || entry["task"] == "" {
			t.Fatalf("invalid delegate_parallel task entry: %#v", entry)
		}
	}
}

func TestBuildPipelineCompletedGeneratesVerifierAndScribeReady(t *testing.T) {
	opplan := `{
		"engagement": "lab-complete",
		"objectives": [
			{"id":"OBJ-1","phase":"recon","title":"Map surface","acceptance_criteria":["done"],"priority":1,"status":"completed","outcome":"objective-met","evidence_refs":["recon/surface.json"]},
			{"id":"OBJ-2","phase":"post-exploit","title":"Prove privilege path","acceptance_criteria":["poc"],"priority":2,"status":"completed","outcome":"finding","evidence_refs":["findings/priv.md"],"blocked_by":["OBJ-1"]},
			{"id":"OBJ-3","phase":"c2","title":"Optional test","acceptance_criteria":["n/a"],"priority":3,"status":"cancelled"},
			{"id":"OBJ-4","phase":"reporting","workflow_stage":"report","title":"Write report","acceptance_criteria":["report"],"priority":4,"status":"pending","blocked_by":["OBJ-2"]}
		]
	}`

	plan := BuildPipeline(strings.NewReader(opplan), PipelineOptions{VerifiedFindings: 1, CandidateFindings: 0})
	if plan.Verdict != "actionable" {
		t.Fatalf("expected actionable plan, got %+v", plan)
	}
	if len(plan.VerificationTasks) != 2 {
		t.Fatalf("expected 2 verification tasks for completed objectives with evidence/finding, got %+v", plan.VerificationTasks)
	}
	for _, vt := range plan.VerificationTasks {
		if vt.Role != "verifier" || vt.Mode != "read_only" {
			t.Fatalf("unexpected verification task: %+v", vt)
		}
		if !strings.Contains(vt.Task, "redteam_gate") || !strings.Contains(vt.Task, "redteam_artifacts") {
			t.Fatalf("verifier task missing tool instructions: %+v", vt)
		}
	}
	if !plan.ScribeReady || plan.ScribeTask == nil || plan.ScribeTask.Role != "scribe" {
		t.Fatalf("expected ScribeReady=true when all non-reporting objectives are terminal, got %+v", plan)
	}

	// Candidate findings from ledger block scribe finalization.
	blocked := BuildPipeline(strings.NewReader(opplan), PipelineOptions{VerifiedFindings: 1, CandidateFindings: 2})
	if blocked.ScribeReady || blocked.ScribeTask != nil {
		t.Fatalf("expected ScribeReady=false when candidate findings remain, got %+v", blocked)
	}
}

func TestBuildPipelineMalformedOpplanIncomplete(t *testing.T) {
	for name, input := range map[string]string{
		"empty":     "",
		"malformed": "{not-json",
		"no-objs":   `{"engagement":"empty","objectives":[]}`,
	} {
		plan := BuildPipeline(strings.NewReader(input), PipelineOptions{})
		if plan.Verdict != "incomplete" || len(plan.Gaps) == 0 {
			t.Fatalf("%s: expected incomplete with gaps, got %+v", name, plan)
		}
	}
}

func TestPipelineToolReadOnlyAndWorkspaceBoundary(t *testing.T) {
	ws := t.TempDir()
	opplanPath := filepath.Join(ws, "opplan.json")
	content := `{"engagement":"lab-tool","objectives":[{"id":"OBJ-1","phase":"recon","title":"Survey","acceptance_criteria":["ok"],"priority":1,"status":"pending"}]}`
	if err := os.WriteFile(opplanPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	tool := &PipelineTool{WorkspaceRoot: ws}
	if !tool.ReadOnly() || tool.RequiresApproval() {
		t.Fatal("PipelineTool must be ReadOnly and not require approval")
	}

	res, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"opplan.json","max_parallel":2}`))
	if err != nil || !res.Executed {
		t.Fatalf("PipelineTool execute failed: res=%+v err=%v", res, err)
	}
	var plan PipelinePlan
	if err := json.Unmarshal(res.Data, &plan); err != nil {
		t.Fatalf("unmarshal pipeline result: %v", err)
	}
	if plan.Engagement != "lab-tool" || len(plan.DelegationTasks) != 1 || plan.DelegationTasks[0].Role != "recon" {
		t.Fatalf("unexpected pipeline tool plan: %+v", plan)
	}

	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"../escape.json"}`)); err == nil {
		t.Fatal("expected PipelineTool to reject path escaping workspace")
	}
}
