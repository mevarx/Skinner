package redteam

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildHandoffPackagesRoleContractsAndSchemas(t *testing.T) {
	plan := BuildHandoff([]HandoffRequest{
		{Role: "Recon", Task: "Map entry points from the capture.", EvidenceRefs: []string{"evidence/proxy.log"}, ObjectiveID: "OBJ-1"},
		{Role: "verifier", Task: "Gate the candidate finding.", EvidenceRefs: []string{"findings/auth.md"}},
	})
	if plan.Check != "handoff" || plan.Verdict != "actionable" || len(plan.Gaps) != 0 {
		t.Fatalf("unexpected handoff plan: %+v", plan)
	}
	if len(plan.Tasks) != 2 {
		t.Fatalf("expected 2 tasks, got %d: %+v", len(plan.Tasks), plan.Tasks)
	}
	recon := plan.Tasks[0]
	if recon.Role != "recon" || recon.Mode != "read_only" || recon.ObjectiveID != "OBJ-1" {
		t.Fatalf("unexpected recon task: %+v", recon)
	}
	if len(recon.Tools) == 0 || len(recon.Inputs) == 0 || len(recon.Outputs) == 0 || len(recon.Acceptance) == 0 || recon.Handoff != "surface" {
		t.Fatalf("recon task is missing its handoff contract: %+v", recon)
	}
	if len(recon.ResultSchema) == 0 || !json.Valid(recon.ResultSchema) {
		t.Fatalf("recon task has invalid result_schema: %s", recon.ResultSchema)
	}
	for _, want := range []string{"Map entry points", "evidence/proxy.log", "Acceptance criteria:", "Return only the JSON object"} {
		if !strings.Contains(recon.Task, want) {
			t.Fatalf("recon task text missing %q: %s", want, recon.Task)
		}
	}
	if plan.DelegateSubagentPayload != nil {
		t.Fatalf("multi-task handoff must not emit a single-subagent payload: %#v", plan.DelegateSubagentPayload)
	}
	entries, ok := plan.DelegateParallelPayload["tasks"].([]map[string]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("unexpected delegate_parallel_payload: %#v", plan.DelegateParallelPayload)
	}
	for _, entry := range entries {
		if entry["mode"] != "read_only" || entry["task"] == "" {
			t.Fatalf("invalid delegate entry: %#v", entry)
		}
		schema, ok := entry["result_schema"].(json.RawMessage)
		if !ok || !json.Valid(schema) {
			t.Fatalf("delegate entry is missing a valid result_schema: %#v", entry)
		}
	}

	single := BuildHandoff([]HandoffRequest{{Role: "scribe", Task: "Write the final report."}})
	if single.Verdict != "actionable" || len(single.Tasks) != 1 {
		t.Fatalf("unexpected single-task handoff: %+v", single)
	}
	if len(single.Tasks[0].ResultSchema) != 0 {
		t.Fatalf("scribe task must not carry a JSON result schema: %s", single.Tasks[0].ResultSchema)
	}
	if !strings.Contains(single.Tasks[0].Task, "Markdown report") {
		t.Fatalf("scribe task must ask for the Markdown report: %s", single.Tasks[0].Task)
	}
	if single.DelegateSubagentPayload == nil || single.DelegateSubagentPayload["role"] != "scribe" {
		t.Fatalf("single-task handoff must emit a delegate_subagent payload: %#v", single.DelegateSubagentPayload)
	}
	if _, hasSchema := single.DelegateSubagentPayload["result_schema"]; hasSchema {
		t.Fatalf("scribe delegate payload must omit result_schema: %#v", single.DelegateSubagentPayload)
	}
}

func TestBuildHandoffRejectsUnknownRolesAndBadRefs(t *testing.T) {
	cases := []struct {
		name     string
		requests []HandoffRequest
		want     string
	}{
		{"empty", nil, "at least one role-bound task"},
		{"unknown-role", []HandoffRequest{{Role: "wizard", Task: "Cast."}}, "unknown red-team role"},
		{"missing-role", []HandoffRequest{{Task: "Do work."}}, "has no role"},
		{"missing-task", []HandoffRequest{{Role: "recon"}}, "has no task text"},
		{"absolute-ref", []HandoffRequest{{Role: "recon", Task: "Map.", EvidenceRefs: []string{"/etc/passwd"}}}, "workspace-relative"},
		{"traversal-ref", []HandoffRequest{{Role: "recon", Task: "Map.", EvidenceRefs: []string{"../secrets.log"}}}, "must not escape the workspace"},
		{"drive-ref", []HandoffRequest{{Role: "recon", Task: "Map.", EvidenceRefs: []string{"C:\\secrets.log"}}}, "workspace-relative"},
	}
	for _, tc := range cases {
		plan := BuildHandoff(tc.requests)
		if plan.Verdict != "incomplete" || len(plan.Gaps) == 0 {
			t.Fatalf("%s: expected incomplete with gaps, got %+v", tc.name, plan)
		}
		if !strings.Contains(strings.Join(plan.Gaps, "; "), tc.want) {
			t.Fatalf("%s: gaps %v missing %q", tc.name, plan.Gaps, tc.want)
		}
		if len(plan.DelegateParallelPayload) != 0 || len(plan.DelegateSubagentPayload) != 0 {
			t.Fatalf("%s: incomplete handoff must not emit delegation payloads: %+v", tc.name, plan)
		}
	}

	tooMany := make([]HandoffRequest, maxHandoffTasks+1)
	for i := range tooMany {
		tooMany[i] = HandoffRequest{Role: "recon", Task: "Map."}
	}
	if plan := BuildHandoff(tooMany); plan.Verdict != "incomplete" || !strings.Contains(strings.Join(plan.Gaps, " "), "too many handoff tasks") {
		t.Fatalf("expected bounded handoff task cap, got %+v", plan)
	}
}

func TestHandoffToolAndMCPAreReadOnlyAndRejectWriteMode(t *testing.T) {
	tool := &HandoffTool{}
	spec := tool.Spec()
	if spec.Name != "redteam_handoff" || !tool.ReadOnly() || tool.RequiresApproval() {
		t.Fatalf("redteam_handoff must be a read-only, approval-free planning tool: %+v", spec)
	}
	args := json.RawMessage(`{"tasks":[{"role":"creds","task":"Triage the captured log for exposed classes."}]}`)
	res, err := tool.Execute(context.Background(), args)
	if err != nil || !res.Executed || res.Error != "" {
		t.Fatalf("handoff tool execute failed: res=%+v err=%v", res, err)
	}
	var plan HandoffPlan
	if err := json.Unmarshal(res.Data, &plan); err != nil || plan.Verdict != "actionable" || len(plan.Tasks) != 1 {
		t.Fatalf("unexpected handoff tool result: plan=%+v err=%v", plan, err)
	}

	badMode, err := tool.Execute(context.Background(), json.RawMessage(`{"tasks":[{"role":"recon","task":"Map."}],"mode":"active"}`))
	if err != nil || badMode.Error == "" {
		t.Fatalf("expected non-read-only mode to be reported incomplete: res=%+v err=%v", badMode, err)
	}
	var badPlan HandoffPlan
	if err := json.Unmarshal(badMode.Data, &badPlan); err != nil || badPlan.Verdict != "incomplete" {
		t.Fatalf("unexpected bad-mode plan: %+v err=%v", badPlan, err)
	}
	if len(badPlan.Tasks) != 0 || badPlan.DelegateParallelPayload != nil || badPlan.DelegateSubagentPayload != nil {
		t.Fatalf("bad-mode plan must not expose populated delegation payloads: %+v", badPlan)
	}
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"tasks":[]}`)); err != nil {
		t.Fatalf("empty task list must return an incomplete plan result, got err=%v", err)
	}
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{not-json}`)); err == nil {
		t.Fatal("expected malformed arguments to return an error")
	}

	mcpResult, err := callMCPTool("redteam_handoff", map[string]any{
		"tasks": []any{map[string]any{"role": "surface", "task": "Audit the compose file."}},
	})
	if err != nil || mcpResult["isError"] == true {
		t.Fatalf("MCP handoff call failed: result=%#v err=%v", mcpResult, err)
	}
	content, ok := mcpResult["content"].([]map[string]any)
	if !ok || len(content) != 1 || !strings.Contains(content[0]["text"].(string), "delegate_subagent_payload") {
		t.Fatalf("unexpected MCP handoff content: %#v", mcpResult)
	}
	mcpBad, err := callMCPTool("redteam_handoff", map[string]any{
		"tasks": []any{map[string]any{"role": "surface", "task": "Audit."}},
		"mode":  "execute",
	})
	if err != nil || mcpBad["isError"] != true {
		t.Fatalf("MCP handoff must reject non-read-only modes: result=%#v err=%v", mcpBad, err)
	}
}
