package redteam

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mevarx/Skinner/internal/tools"
)

func openTestLedger(t *testing.T) *Ledger {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "redteam-ledger.db")
	l, err := NewLedger(dbPath)
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestLedgerIngestReportAndCodeScanAndDedupPreservesVerified(t *testing.T) {
	l := openTestLedger(t)
	ws := t.TempDir()

	detReport := Report{
		Check: "detect",
		Findings: []Finding{
			{
				Rule:        "detect-kerberoast",
				Line:        12,
				EndLine:     15,
				Severity:    "high",
				Phase:       "credential-access",
				Technique:   "T1558.003",
				Indicator:   "rc4-service-ticket-request",
				Remediation: "Enforce AES Kerberos encryption and rotate SPN password.",
			},
			{
				Rule:        "detect-c2-beacon",
				Line:        42,
				Severity:    "critical",
				Phase:       "command-and-control",
				Technique:   "T1071",
				Indicator:   "periodic-beacon-checkin",
				Remediation: "Isolate host and block C2 egress.",
			},
		},
	}

	sum, err := l.IngestReport(ws, "eng-alpha", detReport, "abc123sha256")
	if err != nil {
		t.Fatalf("IngestReport: %v", err)
	}
	if sum.Inserted != 2 || sum.Updated != 0 || sum.Total != 2 || len(sum.FindingIDs) != 2 {
		t.Fatalf("unexpected ingest summary: %+v", sum)
	}
	for _, id := range sum.FindingIDs {
		if !strings.HasPrefix(id, "RT-") || len(id) != 11 {
			t.Fatalf("unexpected finding ID format: %q", id)
		}
	}

	// Verify the first finding with a passing 7/7 AuditGate report.
	gateInput := strings.Join([]string{
		"Title: Kerberoastable service account via RC4 TGS -> offline password cracking",
		"Scope: in-scope lab domain dc01.lab.internal per RoE section 2",
		"Severity: High CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		"Impact: Attacker can request RC4 tickets and escalate privileges after offline cracking.",
		"Proof of concept: Repro step 1 with baseline negative control demonstrated in lab.",
		"Prerequisites: low-privilege domain account, environment dc01, expected 0x17 ticket.",
		"Duplicate: checked prior art and previous report history; first seen in eng-alpha.",
	}, "\n")
	gateRep := AuditGate(strings.NewReader(gateInput))
	verified, err := l.VerifyFinding(sum.FindingIDs[0], StatusVerified, "Confirmed with control test", &gateRep)
	if err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	if verified.Status != StatusVerified || verified.GateScore != 7 {
		t.Fatalf("expected verified with gate_score=7, got %+v", verified)
	}
	if verified.EvidenceSHA256 != "abc123sha256" || verified.Rule != "detect-kerberoast" {
		t.Fatalf("VerifyFinding altered immutable metadata: %+v", verified)
	}

	// Reject invalid status values in VerifyFinding.
	if _, err := l.VerifyFinding(sum.FindingIDs[0], StatusCandidate, "nope", nil); err == nil {
		t.Fatal("expected VerifyFinding to reject candidate status")
	}

	// Re-ingest the exact same report with updated remediation and SHA.
	detReport.Findings[0].Remediation = "Rotate gMSA and disable RC4 across domain."
	reSum, err := l.IngestReport(ws, "eng-alpha", detReport, "def456sha256")
	if err != nil {
		t.Fatalf("re-IngestReport: %v", err)
	}
	if reSum.Inserted != 0 || reSum.Updated != 2 {
		t.Fatalf("expected 0 inserted / 2 updated on re-ingest, got %+v", reSum)
	}

	got, err := l.Get(sum.FindingIDs[0])
	if err != nil || got == nil {
		t.Fatalf("Get(%s): %v %v", sum.FindingIDs[0], got, err)
	}
	if got.Status != StatusVerified {
		t.Fatalf("re-ingest overwrote verified status: %+v", got)
	}
	if got.GateScore != 7 || got.VerifierNotes != "Confirmed with control test" {
		t.Fatalf("re-ingest overwrote verifier fields: %+v", got)
	}
	if got.Remediation != "Rotate gMSA and disable RC4 across domain." || got.EvidenceSHA256 != "def456sha256" {
		t.Fatalf("re-ingest did not refresh metadata: %+v", got)
	}

	// Ingest a CodeScanReport.
	scanRep := CodeScanReport{
		Check: "codescan",
		Hits: []CodeHit{
			{Path: "handlers/exec.go", Line: 27, Sink: "os_exec", Sources: []string{"http_param"}, Score: 0.95},
			{Path: "lib/hash.go", Line: 9, Sink: "crypto", Score: 0.35},
		},
	}
	scanSum, err := l.IngestCodeScan(ws, "eng-alpha", scanRep)
	if err != nil {
		t.Fatalf("IngestCodeScan: %v", err)
	}
	if scanSum.Inserted != 2 || scanSum.Total != 2 {
		t.Fatalf("unexpected codescan ingest summary: %+v", scanSum)
	}

	// Check Query ordering (critical > high > medium > low > info) and filters.
	all, err := l.Query(LedgerQuery{Workspace: ws, Engagement: "eng-alpha"})
	if err != nil {
		t.Fatalf("Query all: %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(all))
	}
	if all[0].Severity != "critical" || all[len(all)-1].Severity != "low" {
		t.Fatalf("expected critical first and low last, got first=%s last=%s", all[0].Severity, all[len(all)-1].Severity)
	}

	onlyVerified, err := l.Query(LedgerQuery{Workspace: ws, Status: StatusVerified})
	if err != nil || len(onlyVerified) != 1 || onlyVerified[0].ID != verified.ID {
		t.Fatalf("unexpected verified query result: %+v err=%v", onlyVerified, err)
	}
	onlyCodeScan, err := l.Query(LedgerQuery{Workspace: ws, SourceTool: "codescan", Technique: "T1059"})
	if err != nil || len(onlyCodeScan) != 1 || onlyCodeScan[0].Location != "handlers/exec.go:27" {
		t.Fatalf("unexpected codescan query result: %+v err=%v", onlyCodeScan, err)
	}
	limited, err := l.Query(LedgerQuery{Workspace: ws, Limit: 2})
	if err != nil || len(limited) != 2 {
		t.Fatalf("expected limit=2, got %d err=%v", len(limited), err)
	}
}

func TestLedgerRedactsSecretsAndExportsMarkdownAndSARIF(t *testing.T) {
	l := openTestLedger(t)
	ws := t.TempDir()
	secret := "SuperSecretPassword98765"

	rec, inserted, err := l.RecordFinding(LedgerFinding{
		Workspace:     ws,
		Engagement:    "eng-redaction",
		SourceTool:    "creds",
		Rule:          "cred-leak",
		Severity:      "high",
		Phase:         "credential-access",
		Technique:     "T1552.001",
		Title:         "Exposed password=" + secret + "\x1b[31m!",
		Indicator:     "token=" + secret,
		Location:      "config/app.env:4",
		Remediation:   "Rotate api_key=" + secret,
		VerifierNotes: "observed passwd=" + secret,
	})
	if err != nil || !inserted {
		t.Fatalf("RecordFinding: inserted=%v err=%v", inserted, err)
	}
	for _, field := range []string{rec.Title, rec.Indicator, rec.Remediation, rec.VerifierNotes} {
		if strings.Contains(field, secret) {
			t.Fatalf("ledger failed to redact secret from stored record: %q", field)
		}
	}

	if _, err := l.VerifyFinding(rec.ID, StatusVerified, "rechecked password="+secret, nil); err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	updated, err := l.Get(rec.ID)
	if err != nil || updated == nil {
		t.Fatalf("Get: %v %v", updated, err)
	}
	if strings.Contains(updated.VerifierNotes, secret) {
		t.Fatalf("VerifyFinding failed to redact secret: %q", updated.VerifierNotes)
	}

	// Add a candidate finding as well so both Markdown sections populate.
	if _, _, err := l.RecordFinding(LedgerFinding{
		Workspace:  ws,
		Engagement: "eng-redaction",
		SourceTool: "detect",
		Rule:       "detect-tunnel",
		Severity:   "medium",
		Phase:      "command-and-control",
		Technique:  "T1572",
		Indicator:  "chisel-tunnel",
		Location:   "line:10",
		Status:     StatusCandidate,
	}); err != nil {
		t.Fatalf("RecordFinding candidate: %v", err)
	}

	findings, err := l.Query(LedgerQuery{Workspace: ws, Engagement: "eng-redaction"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}

	md := ExportMarkdown(findings, "eng-redaction")
	for _, section := range []string{
		"## Summary",
		"## Verified Findings",
		"## Candidate / Unverified Findings",
		"## Defender Handoff",
	} {
		if !strings.Contains(md, section) {
			t.Fatalf("markdown export missing section %q:\n%s", section, md)
		}
	}
	if strings.Contains(md, secret) || strings.Contains(md, "\x1b[31m") {
		t.Fatalf("markdown export leaked secret or ANSI sequence:\n%s", md)
	}

	sarifBytes, err := ExportSARIF(findings)
	if err != nil {
		t.Fatalf("ExportSARIF: %v", err)
	}
	if strings.Contains(string(sarifBytes), secret) || strings.Contains(string(sarifBytes), "\x1b[31m") {
		t.Fatalf("SARIF export leaked secret or ANSI sequence:\n%s", sarifBytes)
	}
	var sarif struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, sarifBytes)
	}
	if sarif.Version != "2.1.0" || !strings.Contains(sarif.Schema, "sarif-2.1.0") {
		t.Fatalf("unexpected SARIF version/schema: %+v", sarif)
	}
	if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 2 || len(sarif.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("unexpected SARIF run counts: %+v", sarif.Runs)
	}
}

func TestLedgerToolsRegistrationAndExecution(t *testing.T) {
	l := openTestLedger(t)
	ws := t.TempDir()
	reg := tools.NewRegistry()
	if err := RegisterLedgerTools(reg, l, ws); err != nil {
		t.Fatalf("RegisterLedgerTools: %v", err)
	}

	qTool := &LedgerQueryTool{Ledger: l, WorkspaceRoot: ws}
	if !qTool.ReadOnly() || qTool.RequiresApproval() {
		t.Fatal("LedgerQueryTool must be ReadOnly and not require approval")
	}
	rTool := &LedgerRecordTool{Ledger: l, WorkspaceRoot: ws}
	if rTool.ReadOnly() || rTool.RequiresApproval() {
		t.Fatal("LedgerRecordTool must be ReadOnly=false and not require approval")
	}

	ctx := context.Background()
	res, err := rTool.Execute(ctx, json.RawMessage(`{
		"action": "record",
		"engagement": "eng-tool",
		"finding": {
			"source_tool": "surface",
			"rule": "docker-sock-mount",
			"severity": "critical",
			"phase": "privilege-escalation",
			"technique": "T1611",
			"indicator": "docker.sock mounted",
			"location": "docker-compose.yml:14",
			"remediation": "Remove docker.sock bind mount."
		}
	}`))
	if err != nil || !res.Executed {
		t.Fatalf("record tool execute failed: res=%+v err=%v", res, err)
	}

	var recPayload struct {
		Inserted bool          `json:"inserted"`
		Finding  LedgerFinding `json:"finding"`
	}
	if err := json.Unmarshal(res.Data, &recPayload); err != nil {
		t.Fatalf("unmarshal record result: %v", err)
	}
	if !recPayload.Inserted || recPayload.Finding.ID == "" {
		t.Fatalf("unexpected record payload: %+v", recPayload)
	}

	vRes, err := rTool.Execute(ctx, json.RawMessage(`{
		"action": "verify",
		"id": "`+recPayload.Finding.ID+`",
		"status": "verified",
		"verifier_notes": "verified offline",
		"gate_report_json": "{\"check\":\"gate\",\"notes\":[\"questions_satisfied=6/7\"]}"
	}`))
	if err != nil || !vRes.Executed {
		t.Fatalf("verify tool execute failed: res=%+v err=%v", vRes, err)
	}

	for _, format := range []string{"json", "md", "sarif"} {
		qRes, err := qTool.Execute(ctx, json.RawMessage(`{"engagement":"eng-tool","status":"verified","format":"`+format+`"}`))
		if err != nil || !qRes.Executed || strings.TrimSpace(qRes.Output) == "" {
			t.Fatalf("query format=%s failed: res=%+v err=%v", format, qRes, err)
		}
	}
}
