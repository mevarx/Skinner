package redteam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mevarx/Skinner/internal/tools"
)

// LedgerQueryTool exposes read-only querying and export of persisted engagement
// findings.
type LedgerQueryTool struct {
	Ledger        *Ledger
	WorkspaceRoot string
}

// Spec implements tools.Tool.
func (t *LedgerQueryTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "redteam_ledger_query",
		Description: "Query persisted red-team engagement findings from the local SQLite ledger and render them as JSON, Markdown, or SARIF v2.1.0. Read-only.",
		Parameters: json.RawMessage(`{
			"type": "object",
			"properties": {
				"engagement": {"type": "string", "description": "Optional engagement identifier filter."},
				"status": {"type": "string", "enum": ["candidate", "verified", "false_positive", "unverified", "mitigated"], "description": "Optional lifecycle status filter."},
				"severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Optional severity filter."},
				"technique": {"type": "string", "description": "Optional MITRE ATT&CK technique ID filter."},
				"phase": {"type": "string", "description": "Optional kill-chain phase filter."},
				"source_tool": {"type": "string", "description": "Optional source analyzer filter."},
				"limit": {"type": "integer", "minimum": 1, "description": "Maximum number of findings to return."},
				"format": {"type": "string", "enum": ["json", "md", "sarif"], "description": "Output format; defaults to json."}
			}
		}`),
	}
}

// RequiresApproval implements tools.Tool.
func (t *LedgerQueryTool) RequiresApproval() bool { return false }

// ReadOnly implements the harness read-only marker so read_only subagents can
// query the engagement ledger.
func (t *LedgerQueryTool) ReadOnly() bool { return true }

// Execute implements tools.Tool.
func (t *LedgerQueryTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	if t.Ledger == nil {
		return tools.Result{}, errors.New("redteam ledger is not configured")
	}
	var in struct {
		Engagement string `json:"engagement"`
		Status     string `json:"status"`
		Severity   string `json:"severity"`
		Technique  string `json:"technique"`
		Phase      string `json:"phase"`
		SourceTool string `json:"source_tool"`
		Limit      int    `json:"limit"`
		Format     string `json:"format"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return tools.Result{}, fmt.Errorf("invalid redteam_ledger_query arguments: %w", err)
		}
	}

	findings, err := t.Ledger.Query(LedgerQuery{
		Workspace:  t.WorkspaceRoot,
		Engagement: in.Engagement,
		Status:     in.Status,
		Severity:   in.Severity,
		Technique:  in.Technique,
		Phase:      in.Phase,
		SourceTool: in.SourceTool,
		Limit:      in.Limit,
	})
	if err != nil {
		return tools.Result{}, err
	}

	switch strings.ToLower(strings.TrimSpace(in.Format)) {
	case "", "json":
		encoded, err := json.MarshalIndent(findings, "", "  ")
		if err != nil {
			return tools.Result{}, err
		}
		return tools.Result{Executed: true, Output: string(encoded), Data: encoded}, nil
	case "md", "markdown":
		md := ExportMarkdown(findings, in.Engagement)
		return tools.Result{Executed: true, Output: md, Data: []byte(md)}, nil
	case "sarif":
		sarif, err := ExportSARIF(findings)
		if err != nil {
			return tools.Result{}, err
		}
		return tools.Result{Executed: true, Output: string(sarif), Data: sarif}, nil
	default:
		return tools.Result{}, fmt.Errorf("unsupported format %q: choose json, md, or sarif", in.Format)
	}
}

// LedgerRecordTool writes findings, ingests analyzer/codescan reports, and
// records verification decisions in the local SQLite ledger.
type LedgerRecordTool struct {
	Ledger        *Ledger
	WorkspaceRoot string
}

// Spec implements tools.Tool.
func (t *LedgerRecordTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "redteam_ledger_record",
		Description: "Record, ingest, or verify findings in the local SQLite red-team engagement ledger. Secret values are redacted before storage.",
		Parameters: json.RawMessage(`{
			"type": "object",
			"properties": {
				"action": {"type": "string", "enum": ["ingest_report", "ingest_codescan", "record", "verify"], "description": "Ledger write action."},
				"engagement": {"type": "string", "description": "Engagement identifier."},
				"report_json": {"type": "string", "description": "JSON-encoded Report or CodeScanReport for ingest actions."},
				"evidence_sha256": {"type": "string", "description": "Optional SHA-256 digest of the source evidence."},
				"finding": {
					"type": "object",
					"description": "Inline LedgerFinding fields for action=record.",
					"properties": {
						"source_tool": {"type": "string"},
						"rule": {"type": "string"},
						"severity": {"type": "string"},
						"phase": {"type": "string"},
						"technique": {"type": "string"},
						"title": {"type": "string"},
						"indicator": {"type": "string"},
						"location": {"type": "string"},
						"remediation": {"type": "string"},
						"evidence_sha256": {"type": "string"},
						"status": {"type": "string"},
						"verifier_notes": {"type": "string"}
					}
				},
				"id": {"type": "string", "description": "Finding ID (RT-<8hex>) for action=verify."},
				"status": {"type": "string", "enum": ["verified", "false_positive", "unverified", "mitigated"], "description": "Verification status for action=verify."},
				"verifier_notes": {"type": "string", "description": "Verifier notes for action=verify (redacted before storage)."},
				"gate_report_json": {"type": "string", "description": "Optional JSON-encoded AuditGate Report to extract the 0..7 gate score."}
			},
			"required": ["action"]
		}`),
	}
}

// RequiresApproval implements tools.Tool.
func (t *LedgerRecordTool) RequiresApproval() bool { return false }

// ReadOnly implements the harness read-only marker. Recording mutates the ledger.
func (t *LedgerRecordTool) ReadOnly() bool { return false }

// Execute implements tools.Tool.
func (t *LedgerRecordTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	if t.Ledger == nil {
		return tools.Result{}, errors.New("redteam ledger is not configured")
	}
	var in struct {
		Action         string         `json:"action"`
		Engagement     string         `json:"engagement"`
		ReportJSON     string         `json:"report_json"`
		EvidenceSHA256 string         `json:"evidence_sha256"`
		Finding        *LedgerFinding `json:"finding"`
		ID             string         `json:"id"`
		Status         string         `json:"status"`
		VerifierNotes  string         `json:"verifier_notes"`
		GateReportJSON string         `json:"gate_report_json"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.Result{}, fmt.Errorf("invalid redteam_ledger_record arguments: %w", err)
	}

	var payload any
	switch strings.ToLower(strings.TrimSpace(in.Action)) {
	case "ingest_report":
		if strings.TrimSpace(in.ReportJSON) == "" {
			return tools.Result{}, errors.New("report_json is required for ingest_report")
		}
		var report Report
		if err := json.Unmarshal([]byte(in.ReportJSON), &report); err != nil {
			return tools.Result{}, fmt.Errorf("invalid report_json: %w", err)
		}
		summary, err := t.Ledger.IngestReport(t.WorkspaceRoot, in.Engagement, report, in.EvidenceSHA256)
		if err != nil {
			return tools.Result{}, err
		}
		payload = summary

	case "ingest_codescan":
		if strings.TrimSpace(in.ReportJSON) == "" {
			return tools.Result{}, errors.New("report_json is required for ingest_codescan")
		}
		var scan CodeScanReport
		if err := json.Unmarshal([]byte(in.ReportJSON), &scan); err != nil {
			return tools.Result{}, fmt.Errorf("invalid report_json for codescan: %w", err)
		}
		summary, err := t.Ledger.IngestCodeScan(t.WorkspaceRoot, in.Engagement, scan)
		if err != nil {
			return tools.Result{}, err
		}
		payload = summary

	case "record":
		if in.Finding == nil {
			return tools.Result{}, errors.New("finding is required for action=record")
		}
		f := *in.Finding
		if strings.TrimSpace(f.Workspace) == "" {
			f.Workspace = t.WorkspaceRoot
		}
		if strings.TrimSpace(f.Engagement) == "" {
			f.Engagement = in.Engagement
		}
		if strings.TrimSpace(f.EvidenceSHA256) == "" {
			f.EvidenceSHA256 = in.EvidenceSHA256
		}
		rec, inserted, err := t.Ledger.RecordFinding(f)
		if err != nil {
			return tools.Result{}, err
		}
		payload = map[string]any{
			"inserted": inserted,
			"finding":  rec,
		}

	case "verify":
		var gateReport *Report
		if strings.TrimSpace(in.GateReportJSON) != "" {
			var parsed Report
			if err := json.Unmarshal([]byte(in.GateReportJSON), &parsed); err != nil {
				return tools.Result{}, fmt.Errorf("invalid gate_report_json: %w", err)
			}
			gateReport = &parsed
		}
		rec, err := t.Ledger.VerifyFinding(in.ID, in.Status, in.VerifierNotes, gateReport)
		if err != nil {
			return tools.Result{}, err
		}
		payload = rec

	default:
		return tools.Result{}, fmt.Errorf("unknown ledger action %q: choose ingest_report, ingest_codescan, record, or verify", in.Action)
	}

	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	return tools.Result{Executed: true, Output: string(encoded), Data: encoded}, nil
}

// RegisterLedgerTools registers redteam_ledger_query and redteam_ledger_record
// on registry bound to ledger and workspaceRoot.
func RegisterLedgerTools(registry *tools.Registry, ledger *Ledger, workspaceRoot string) error {
	if err := registry.Register(&LedgerQueryTool{Ledger: ledger, WorkspaceRoot: workspaceRoot}); err != nil {
		return err
	}
	return registry.Register(&LedgerRecordTool{Ledger: ledger, WorkspaceRoot: workspaceRoot})
}
