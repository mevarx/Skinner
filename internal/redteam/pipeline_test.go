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
		schema, ok := entry["result_schema"].(json.RawMessage)
		if !ok || !json.Valid(schema) {
			t.Fatalf("delegate_parallel task entry is missing a valid result_schema: %#v", entry)
		}
	}
	for _, task := range plan.DelegationTasks {
		if len(task.ResultSchema) == 0 || !json.Valid(task.ResultSchema) {
			t.Fatalf("delegation task %s is missing a valid result schema", task.Role)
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
	if len(blocked.VerificationTasks) != len(plan.VerificationTasks)+1 {
		t.Fatalf("expected one extra candidate verification task, got %+v", blocked.VerificationTasks)
	}
	last := blocked.VerificationTasks[len(blocked.VerificationTasks)-1]
	if last.Role != "verifier" || last.Title != "Verify candidate ledger findings" {
		t.Fatalf("unexpected candidate verification task: %+v", last)
	}
}

func TestBuildPipelineEmitsReplanAndCandidateVerificationTasks(t *testing.T) {
	opplan := `{
		"engagement": "lab-replan",
		"facts": [{"id":"FACT-1","statement":"Egress is blocked","verified":false}],
		"objectives": [
			{"id":"OBJ-1","phase":"initial-access","workflow_stage":"phish","title":"Triage captured login page","acceptance_criteria":["classified"],"priority":1,"status":"blocked","notes":"waiting on scope capture","blocked_by":["OBJ-2"],"required_fact_ids":["FACT-1"]},
			{"id":"OBJ-2","phase":"recon","title":"Capture scope","acceptance_criteria":["scope recorded"],"priority":2,"status":"pending"},
			{"id":"OBJ-3","phase":"post-exploit","title":"Review container config","acceptance_criteria":["escape paths listed"],"priority":3,"status":"pending"}
		]
	}`
	plan := BuildPipeline(strings.NewReader(opplan), PipelineOptions{MaxParallel: 2, CandidateFindings: 2})
	if plan.Verdict != "actionable" {
		t.Fatalf("unexpected plan verdict: %+v", plan)
	}
	if len(plan.DelegationTasks) != 2 {
		t.Fatalf("expected 2 ready delegation tasks, got %+v", plan.DelegationTasks)
	}
	if len(plan.ReplanTasks) != 1 {
		t.Fatalf("expected 1 replan task for the blocked objective, got %+v", plan.ReplanTasks)
	}
	replan := plan.ReplanTasks[0]
	if replan.ObjectiveID != "OBJ-1" || replan.Role != "phishing" || replan.Mode != "read_only" {
		t.Fatalf("unexpected replan task: %+v", replan)
	}
	if len(replan.ResultSchema) == 0 || !json.Valid(replan.ResultSchema) || len(replan.Tools) == 0 || len(replan.AcceptanceCriteria) == 0 {
		t.Fatalf("replan task is missing its handoff contract: %+v", replan)
	}
	for _, want := range []string{"blocked", "OBJ-2", "FACT-1 (unverified)", "Do not contact targets"} {
		if !strings.Contains(replan.Task, want) {
			t.Fatalf("replan task text missing %q: %s", want, replan.Task)
		}
	}
	if len(plan.VerificationTasks) != 1 {
		t.Fatalf("expected the candidate verification task, got %+v", plan.VerificationTasks)
	}
	candidate := plan.VerificationTasks[0]
	if candidate.Role != "verifier" || candidate.Mode != "read_only" || candidate.Phase != "verify" {
		t.Fatalf("unexpected candidate verification task: %+v", candidate)
	}
	if len(candidate.ResultSchema) == 0 || !json.Valid(candidate.ResultSchema) || len(candidate.Tools) == 0 {
		t.Fatalf("candidate verification task is missing its contract: %+v", candidate)
	}
	for _, want := range []string{"2 candidate", "redteam_ledger_query", "redteam_gate", "redteam_artifacts", "redteam_ledger_record"} {
		if !strings.Contains(candidate.Task, want) {
			t.Fatalf("candidate verification task missing %q: %s", want, candidate.Task)
		}
	}
	if plan.ScribeReady || plan.ScribeTask != nil {
		t.Fatalf("scribe must stay deferred while evidence is blocked and candidates remain: %+v", plan)
	}
	entries, ok := plan.DelegateParallelPayload["tasks"].([]map[string]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("unexpected delegate_parallel_payload: %#v", plan.DelegateParallelPayload)
	}
	for _, entry := range entries {
		if _, ok := entry["result_schema"].(json.RawMessage); !ok {
			t.Fatalf("delegation payload entry missing result_schema: %#v", entry)
		}
	}
}

func TestPipelineMCPForwardsFindingCounts(t *testing.T) {
	opplan := `{"engagement":"lab-mcp","objectives":[{"id":"OBJ-1","phase":"recon","title":"Survey","acceptance_criteria":["ok"],"priority":1,"status":"pending"}]}`
	result, err := callMCPTool("redteam_pipeline", map[string]any{
		"evidence":           opplan,
		"candidate_findings": float64(2),
	})
	if err != nil || result["isError"] == true {
		t.Fatalf("MCP pipeline call failed: result=%#v err=%v", result, err)
	}
	content, ok := result["content"].([]map[string]any)
	if !ok || len(content) != 1 || !strings.Contains(content[0]["text"].(string), "Verify candidate ledger findings") {
		t.Fatalf("MCP pipeline did not forward candidate_findings: %#v", result)
	}
}

func TestBuildPipelineCapsReplanAndUsesTechniqueRoleFallback(t *testing.T) {
	opplan := `{
		"engagement": "lab-replan-cap",
		"objectives": [
			{"id":"OBJ-1","phase":"custom-phase","title":"Resolve token replay","acceptance_criteria":["plan"],"priority":1,"status":"blocked","notes":"needs analysis","mitre":["T1558.003"]},
			{"id":"OBJ-2","phase":"recon","title":"Second blocked","acceptance_criteria":["plan"],"priority":2,"status":"blocked","notes":"needs scope"}
		]
	}`
	plan := BuildPipeline(strings.NewReader(opplan), PipelineOptions{MaxParallel: 1})
	if len(plan.ReplanTasks) != 1 || plan.ReplanTasks[0].ObjectiveID != "OBJ-1" {
		t.Fatalf("expected replan tasks capped at 1, got %+v", plan.ReplanTasks)
	}
	if plan.ReplanTasks[0].Role != "detection" {
		t.Fatalf("expected MITRE fallback route to detection, got %+v", plan.ReplanTasks[0])
	}
	if !strings.Contains(strings.Join(plan.Notes, " "), "replan tasks capped at max_parallel=1") {
		t.Fatalf("expected cap note, got %v", plan.Notes)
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

	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(ws, "link.json")
	if err := os.Symlink(outside, linkPath); err == nil {
		if _, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"link.json"}`)); err == nil {
			t.Fatal("expected PipelineTool to reject symlink input")
		}
	}

	clamped := BuildPipeline(strings.NewReader(content), PipelineOptions{VerifiedFindings: -2, CandidateFindings: -1})
	if clamped.Verdict != "actionable" {
		t.Fatalf("unexpected plan for negative finding counts: %+v", clamped)
	}
}
