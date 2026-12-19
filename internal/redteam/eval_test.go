package redteam

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvalDetectPrecisionAndZeroSecretEcho(t *testing.T) {
	secrets := []string{"EvalSecretPass12345", "AKIAIOSFODNN7EXAMPLE"}
	lines := []string{
		"Computer=WK01 process=procdump64.exe cmdline=procdump64.exe -ma lsass.exe",
		"Computer=DC01 EventID=4769 ServiceName=HTTP/web01 TicketEncryptionType=0x17",
		"Computer=WK01 cobaltstrike beacon checkin jitter=15",
		"config password=" + secrets[0] + " aws_key=" + secrets[1],
	}
	for i := 0; i < 10; i++ {
		lines = append(lines, "EventID=4625 Computer=DC01 user=jdoe logon failure")
	}
	lines = append(lines, "EventID=4624 Computer=DC01 user=jdoe logon success")

	rep := AuditDetect(strings.NewReader(strings.Join(lines, "\n")))
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable detect report, got %+v", rep)
	}
	foundRules := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		foundRules[f.Rule] = true
	}
	for _, want := range []string{
		"detect-lsass-access",
		"detect-kerberoast",
		"detect-c2-beacon",
		"detect-spray-success",
	} {
		if !foundRules[want] {
			t.Fatalf("missing expected rule %q in %+v", want, rep.Findings)
		}
	}
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("AuditDetect echoed secret %q", secret)
		}
	}
}

func TestEvalCodeScanCorpusRanking(t *testing.T) {
	root := t.TempDir()
	sinkFile := `import os
from flask import request

def handle():
    arg = request.args.get("target")
    return os.system(arg)
`
	cleanFile := `def format_name(first, last):
    return f"{first} {last}".strip()
`
	if err := os.WriteFile(filepath.Join(root, "routes"), []byte(""), 0o600); err == nil {
		_ = os.Remove(filepath.Join(root, "routes"))
	}
	if err := os.MkdirAll(filepath.Join(root, "routes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "routes", "exec_view.py"), []byte(sinkFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "helpers.py"), []byte(cleanFile), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := ScanSourceTree(root, CodeScanOptions{})
	if rep.Verdict != "actionable" || len(rep.Hits) == 0 {
		t.Fatalf("expected actionable codescan hit on corpus, got %+v", rep)
	}
	if rep.Hits[0].Path != "routes/exec_view.py" || rep.Hits[0].Sink != "os_exec" {
		t.Fatalf("expected os_exec sink ranked first, got %+v", rep.Hits)
	}
	for _, hit := range rep.Hits {
		if hit.Path == "helpers.py" {
			t.Fatalf("expected clean helper file to have no sink hit, got %+v", hit)
		}
	}
}

func TestEvalGateCatchesDefectsAndPassesCompleteRecord(t *testing.T) {
	flawed := strings.Join([]string{
		"Title: Interesting issue",
		"Severity: Critical",
		"Impact: Attack chain could pivot to admin.",
		"Notes: We are stacking CVSS scores to reach critical.",
		"Config: password=LeakValue123456",
	}, "\n")
	bad := AuditGate(strings.NewReader(flawed))
	if bad.Verdict != "actionable" {
		t.Fatalf("expected actionable gate report for flawed record, got %+v", bad)
	}
	badRules := make(map[string]bool, len(bad.Findings))
	for _, f := range bad.Findings {
		badRules[f.Rule] = true
	}
	for _, want := range []string{
		"gate-chain-unproven",
		"gate-severity-stacked",
		"gate-secret-value",
		"gate-title-weak",
	} {
		if !badRules[want] {
			t.Fatalf("expected gate to catch %q, got %+v", want, bad.Findings)
		}
	}
	rawBad, _ := json.Marshal(bad)
	if strings.Contains(string(rawBad), "LeakValue123456") {
		t.Fatal("AuditGate echoed secret value")
	}

	complete := strings.Join([]string{
		"Title: API export endpoint via path traversal -> arbitrary file read",
		"Scope: in-scope staging API api.lab.local per authorized RoE",
		"Severity: High CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		"Impact: Allows an attacker to read configuration files outside the export directory.",
		"Proof of concept: Repro curl request with baseline negative control validated.",
		"Prerequisites: low-privilege account, endpoint /export, expected HTTP 200 fixture.",
		"Duplicate: checked prior art and previous report history; first seen here.",
	}, "\n")
	good := AuditGate(strings.NewReader(complete))
	if good.Verdict != "clear" || len(good.Findings) != 0 {
		t.Fatalf("expected clear 7/7 gate report, got %+v", good)
	}
	score, ok := extractGateScore(good)
	if !ok || score != 7 {
		t.Fatalf("expected gate score 7/7, got %d (ok=%v) notes=%v", score, ok, good.Notes)
	}
}

func TestEvalEndToEndPipelineToLedgerExport(t *testing.T) {
	ws := t.TempDir()
	ledger, err := NewLedger(filepath.Join(ws, "eval.db"))
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}
	defer ledger.Close()

	opplan := `{
		"engagement": "eval-e2e",
		"objectives": [
			{"id":"OBJ-1","phase":"recon","workflow_stage":"scope","title":"Collect auth logs","acceptance_criteria":["logs hashed"],"priority":1,"status":"completed","outcome":"finding","evidence_refs":["evidence/auth.log"]},
			{"id":"OBJ-2","phase":"reporting","workflow_stage":"report","title":"Final report","acceptance_criteria":["handoff complete"],"priority":2,"status":"pending","blocked_by":["OBJ-1"]}
		]
	}`
	plan := BuildPipeline(strings.NewReader(opplan), PipelineOptions{})
	if !plan.ScribeReady || len(plan.VerificationTasks) != 1 || plan.VerificationTasks[0].Role != "verifier" {
		t.Fatalf("unexpected pipeline state: %+v", plan)
	}

	det := AuditDetect(strings.NewReader("EventID=4769 ServiceName=HTTP/app01 TicketEncryptionType=0x17\n"))
	sum, err := ledger.IngestReport(ws, "eval-e2e", det, "deadbeefcafebabe")
	if err != nil || sum.Inserted != 1 {
		t.Fatalf("IngestReport: sum=%+v err=%v", sum, err)
	}

	gate := AuditGate(strings.NewReader(strings.Join([]string{
		"Title: Service account via RC4 Kerberoasting -> offline hash recovery",
		"Scope: in-scope lab host app01 per RoE",
		"Severity: High CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		"Impact: Attacker can crack weak SPN credentials offline and escalate.",
		"PoC: Repro step 1 with negative control validated.",
		"Prerequisites: domain user account, environment app01, expected 0x17 ticket.",
		"Duplicate: checked prior art and previous reports; novel.",
	}, "\n")))

	verified, err := ledger.VerifyFinding(sum.FindingIDs[0], StatusVerified, "gate passed", &gate)
	if err != nil || verified.Status != StatusVerified || verified.GateScore != 7 {
		t.Fatalf("VerifyFinding: rec=%+v err=%v", verified, err)
	}

	findings, err := ledger.Query(LedgerQuery{Workspace: ws, Engagement: "eval-e2e"})
	if err != nil || len(findings) != 1 {
		t.Fatalf("Query: len=%d err=%v", len(findings), err)
	}

	md := ExportMarkdown(findings, "eval-e2e")
	for _, want := range []string{"## Summary", "## Verified Findings", "## Candidate / Unverified Findings", "## Defender Handoff", verified.ID} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}

	sarif, err := ExportSARIF(findings)
	if err != nil {
		t.Fatalf("ExportSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarif, &parsed); err != nil {
		t.Fatalf("invalid SARIF output: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
}
