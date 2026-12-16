package redteam

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditOpplan(t *testing.T) {
	valid := `{
	  "engagement": "lab-a",
	  "threat_profile": "opportunistic external",
	  "objectives": [
	    {"id":"OBJ-1","phase":"recon","workflow_stage":"scope","title":"Confirm scope","acceptance_criteria":["scope recorded"],"priority":1,"status":"pending","owner":"recon"},
	    {"id":"OBJ-2","phase":"post-exploit","workflow_stage":"verify","title":"Verify proof","acceptance_criteria":["proof recorded"],"priority":2,"status":"pending","owner":"verifier","blocked_by":["OBJ-1"],"required_fact_ids":["FACT-1"]}
	  ],
	  "facts": [{"id":"FACT-1","statement":"The lab has no network.","verified":false}]
	}`
	rep := AuditOpplan(strings.NewReader(valid))
	if rep.Verdict != "clear" || len(rep.Findings) != 0 {
		t.Fatalf("expected clear OPPLAN, got %+v", rep)
	}
	if len(rep.Ready) != 1 || rep.Ready[0] != "OBJ-1" {
		t.Fatalf("expected only OBJ-1 ready, got %+v", rep.Ready)
	}
	if rep.Next == nil || rep.Next.ID != "OBJ-1" {
		t.Fatalf("expected next OBJ-1, got %+v", rep.Next)
	}
	if rep.Progress.Total != 2 || rep.Progress.Pending != 2 {
		t.Fatalf("unexpected progress: %+v", rep.Progress)
	}
	status := RenderOpplanStatus(rep, 10)
	for _, want := range []string{"<OPPLAN_STATUS>", "OBJ-1", "OBJ-2", "**Next**: OBJ-1", "</OPPLAN_STATUS>"} {
		if !strings.Contains(status, want) {
			t.Fatalf("status missing %q:\n%s", want, status)
		}
	}

	progressed := `{
	  "engagement":"lab-a",
	  "objectives":[
	    {"id":"OBJ-1","phase":"recon","title":"Confirm scope","acceptance_criteria":["scope recorded"],"priority":1,"status":"completed","outcome":"objective-met","evidence_refs":["recon/scope.md"]},
	    {"id":"OBJ-2","phase":"post-exploit","title":"Verify proof","acceptance_criteria":["proof recorded"],"priority":2,"status":"pending","blocked_by":["OBJ-1"],"required_fact_ids":["FACT-1"]}
	  ],
	  "facts":[{"id":"FACT-1","statement":"The lab has no network.","verified":true,"evidence_refs":["plan/lab.md"]}]
	}`
	rep = AuditOpplan(strings.NewReader(progressed))
	if rep.Verdict != "clear" || len(rep.Ready) != 1 || rep.Ready[0] != "OBJ-2" {
		t.Fatalf("expected clear progress with OBJ-2 ready, got %+v", rep)
	}
	if rep.Progress.Completed != 1 || rep.Progress.Pending != 1 {
		t.Fatalf("unexpected progress: %+v", rep.Progress)
	}

	broken := `{
	  "engagement":"lab-a",
	  "objectives":[
	    {"id":"OBJ-1","phase":"nonsense","title":"","priority":0,"status":"in-progress","blocked_by":["OBJ-9"],"required_fact_ids":["FACT-X"],"workflow_stage":"nope","acceptance_criteria":[]},
	    {"id":"OBJ-1","phase":"recon","title":"duplicate","priority":1,"status":"completed","acceptance_criteria":["x"]},
	    {"id":"OBJ-3","phase":"recon","title":"cycle a","priority":2,"status":"pending","blocked_by":["OBJ-4"],"acceptance_criteria":["x"]},
	    {"id":"OBJ-4","phase":"recon","title":"cycle b","priority":3,"status":"pending","blocked_by":["OBJ-3"],"acceptance_criteria":["x"]},
	    {"id":"OBJ-5","phase":"recon","title":"completed without proof","priority":4,"status":"completed","acceptance_criteria":["x"]},
	    {"id":"OBJ-6","phase":"recon","title":"started early","priority":5,"status":"in-progress","blocked_by":["OBJ-1"],"required_fact_ids":["FACT-1"],"acceptance_criteria":["x"]}
	  ],
	  "facts":[{"id":"FACT-1","statement":"unverified","verified":false}],
	  "notes":"password=SuperSecret123"
	}`
	rep = AuditOpplan(strings.NewReader(broken))
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable broken OPPLAN, got %+v", rep)
	}
	for _, rule := range []string{
		"opplan-objective-duplicate", "opplan-phase-invalid", "opplan-objective-title-missing",
		"opplan-priority-invalid", "opplan-acceptance-missing", "opplan-workflow-stage-unknown",
		"opplan-dependency-unknown", "opplan-fact-unknown", "opplan-dependency-cycle",
		"opplan-completed-unproven", "opplan-completed-outcome-missing", "opplan-dependency-unmet",
		"opplan-fact-unverified", "opplan-secret-value",
	} {
		if !hasOpplanRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	raw, _ := json.Marshal(rep)
	if bytes.Contains(raw, []byte("SuperSecret123")) {
		t.Fatal("OPPLAN report leaked a secret value")
	}

	if rep := AuditOpplan(strings.NewReader("")); rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
		t.Fatalf("expected incomplete empty OPPLAN, got %+v", rep)
	}
	if rep := AuditOpplan(strings.NewReader(`{"objectives":[]}`)); rep.Verdict != "incomplete" {
		t.Fatalf("expected incomplete empty objectives, got %+v", rep)
	}
}

func TestOpplanTransitionsAndTemplate(t *testing.T) {
	if err := OpplanTransition("pending", "in-progress"); err != nil {
		t.Fatalf("pending -> in-progress: %v", err)
	}
	if err := OpplanTransition("blocked", "in-progress"); err != nil {
		t.Fatalf("blocked -> in-progress: %v", err)
	}
	if err := OpplanTransition("completed", "in-progress"); err == nil {
		t.Fatal("completed must be terminal")
	}
	if err := OpplanTransition("pending", "completed"); err == nil {
		t.Fatal("pending -> completed must be refused")
	}

	rep := AuditOpplan(strings.NewReader(OpplanTemplate()))
	if rep.Verdict != "clear" || rep.Progress.Total != 2 {
		t.Fatalf("template must parse cleanly, got %+v", rep)
	}
}

func hasOpplanRule(rep OpplanReport, rule string) bool {
	for _, finding := range rep.Findings {
		if finding.Rule == rule {
			return true
		}
	}
	return false
}
