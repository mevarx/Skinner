package redteam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mevarx/Skinner/internal/tools"
)

// AnalyzerTool exposes one offline red-team analyzer as a native Skinner tool so
// a running agent can call it in-session, without an MCP server. Evidence comes
// either inline or from a workspace file; both are bounded and never fetched
// from the network.
type AnalyzerTool struct {
	Name           string
	Description    string
	Kind           string
	WorkspaceRoot  string
	SameToolLimit  int
	TotalToolLimit int
}

var analyzerSchemas = map[string]string{
	"recon":     `{"type":"object","properties":{"evidence":{"type":"string","description":"Captured log lines, HTTP responses, or JSONL telemetry."},"path":{"type":"string","description":"Workspace-relative file holding the evidence."}}}`,
	"surface":   `{"type":"object","properties":{"evidence":{"type":"string","description":"Dockerfile, Compose file, or Kubernetes manifest content."},"path":{"type":"string","description":"Workspace-relative manifest path."},"kind":{"type":"string","enum":["auto","dockerfile","compose","k8s"],"description":"Manifest kind; defaults to auto."}}}`,
	"sigma":     `{"type":"object","properties":{"evidence":{"type":"string","description":"Sigma rule YAML."},"path":{"type":"string","description":"Workspace-relative rule path."}}}`,
	"yara":      `{"type":"object","properties":{"evidence":{"type":"string","description":"YARA rule source."},"path":{"type":"string","description":"Workspace-relative rule path."}}}`,
	"opsec":     `{"type":"object","properties":{"evidence":{"type":"string","description":"Skinner headless JSONL tool_result events."},"path":{"type":"string","description":"Workspace-relative JSONL path."}}}`,
	"plan":      `{"type":"object","properties":{"evidence":{"type":"string","description":"Raw evidence or an earlier red-team JSON report."},"path":{"type":"string","description":"Workspace-relative evidence path."}}}`,
	"phish":     `{"type":"object","properties":{"evidence":{"type":"string","description":"Captured phishing page source, HTTP headers, or proxy log."},"path":{"type":"string","description":"Workspace-relative capture path."}}}`,
	"creds":     `{"type":"object","properties":{"evidence":{"type":"string","description":"Captured auth logs, HTTP headers, session captures, or configuration."},"path":{"type":"string","description":"Workspace-relative artifact path."}}}`,
	"detect":    `{"type":"object","properties":{"evidence":{"type":"string","description":"Captured host, network, or authentication telemetry."},"path":{"type":"string","description":"Workspace-relative evidence path."}}}`,
	"kit":       `{"type":"object","properties":{"path":{"type":"string","description":"Workspace-relative directory of the suspect source tree."}},"required":["path"]}`,
	"arsenal":   `{"type":"object","properties":{"path":{"type":"string","description":"Workspace-relative directory of the tool collection."}},"required":["path"]}`,
	"gate":      `{"type":"object","properties":{"evidence":{"type":"string","description":"Finding or report record with title, impact, reproduction, and severity fields."},"path":{"type":"string","description":"Workspace-relative finding path."}}}`,
	"workflow":  `{"type":"object","properties":{"evidence":{"type":"string","description":"Objective, engagement brief, or scope notes."},"path":{"type":"string","description":"Workspace-relative objective path."},"kind":{"type":"string","enum":["auto","red-team","bug-bounty","pentest"],"description":"Engagement kind; defaults to auto-detect."}}}`,
	"opplan":    `{"type":"object","properties":{"evidence":{"type":"string","description":"OPPLAN JSON document with objectives, facts, dependencies, and status."},"path":{"type":"string","description":"Workspace-relative OPPLAN path."}}}`,
	"codescan":  `{"type":"object","properties":{"path":{"type":"string","description":"Workspace-relative source directory to rank."},"extensions":{"type":"string","description":"Optional comma-separated extension list, for example .go,.ts."},"max_files":{"type":"integer","minimum":1,"description":"Optional file cap."},"max_hits":{"type":"integer","minimum":1,"description":"Optional hit cap."}},"required":["path"]}`,
	"artifacts": `{"type":"object","properties":{"evidence":{"type":"string","description":"Engagement artifact manifest JSON with id, path, sha256, size, kind, and status."},"path":{"type":"string","description":"Workspace-relative manifest path."},"root":{"type":"string","description":"Workspace-relative directory containing the artifacts; defaults to the workspace root."}}}`,
}

// Spec implements tools.Tool.
func (t *AnalyzerTool) Spec() tools.ToolSpec {
	schema, ok := analyzerSchemas[t.Kind]
	if !ok {
		schema = `{"type":"object","properties":{}}`
	}
	return tools.ToolSpec{Name: t.Name, Description: t.Description, Parameters: json.RawMessage(schema)}
}

// RequiresApproval implements tools.Tool. Every analyzer is read-only.
func (t *AnalyzerTool) RequiresApproval() bool { return false }

// ReadOnly implements the harness's read-only marker. It is what lets a
// delegated read_only subagent keep these analyzers: without it the worker
// registry drops the tool and the role can no longer do its job.
func (t *AnalyzerTool) ReadOnly() bool { return true }

// Execute implements tools.Tool.
func (t *AnalyzerTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	var in struct {
		Evidence   string `json:"evidence"`
		Path       string `json:"path"`
		Kind       string `json:"kind"`
		Extensions string `json:"extensions"`
		MaxFiles   int    `json:"max_files"`
		MaxHits    int    `json:"max_hits"`
		Root       string `json:"root"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return tools.Result{}, fmt.Errorf("invalid %s arguments: %w", t.Name, err)
		}
	}

	if t.Kind == "kit" || t.Kind == "arsenal" || t.Kind == "codescan" {
		if strings.TrimSpace(in.Path) == "" {
			return tools.Result{}, fmt.Errorf("%s needs a workspace-relative directory path", t.Name)
		}
		dir, err := t.resolveWorkspaceDir(in.Path)
		if err != nil {
			return tools.Result{}, err
		}
		switch t.Kind {
		case "arsenal":
			return t.encode(AuditArsenal(dir))
		case "codescan":
			return t.encodeCodeScan(ScanSourceTree(dir, CodeScanOptions{
				Extensions: in.Extensions, MaxFiles: in.MaxFiles, MaxHits: in.MaxHits,
			}))
		default:
			return t.encode(AuditKit(dir))
		}
	}

	evidence := in.Evidence
	if strings.TrimSpace(evidence) == "" && strings.TrimSpace(in.Path) != "" {
		data, err := t.readWorkspaceFile(in.Path)
		if err != nil {
			return tools.Result{}, err
		}
		evidence = data
	}
	if strings.TrimSpace(evidence) == "" {
		return tools.Result{}, fmt.Errorf("%s needs evidence or a workspace path", t.Name)
	}

	var report Report
	switch t.Kind {
	case "recon":
		report = Recon(strings.NewReader(evidence))
	case "surface":
		report = AuditSurface(strings.NewReader(evidence), in.Kind)
	case "sigma":
		report = LintSigma(strings.NewReader(evidence))
	case "yara":
		report = LintYARA(strings.NewReader(evidence))
	case "opsec":
		same, total := t.SameToolLimit, t.TotalToolLimit
		if same <= 0 {
			same = DefaultSameToolLimit
		}
		if total <= 0 {
			total = DefaultTotalToolLimit
		}
		report = ReviewOpsec(strings.NewReader(evidence), same, total)
	case "plan":
		report = Plan(strings.NewReader(evidence))
	case "phish":
		report = AuditPhish(strings.NewReader(evidence))
	case "creds":
		report = AuditCreds(strings.NewReader(evidence))
	case "detect":
		report = AuditDetect(strings.NewReader(evidence))
	case "gate":
		report = AuditGate(strings.NewReader(evidence))
	case "workflow":
		return t.encodeWorkflow(AuditWorkflowKind(strings.NewReader(evidence), in.Kind))
	case "opplan":
		return t.encodeOpplan(AuditOpplan(strings.NewReader(evidence)))
	case "artifacts":
		artifactRoot := ""
		if strings.TrimSpace(in.Root) != "" {
			dir, err := t.resolveWorkspaceDir(in.Root)
			if err != nil {
				return tools.Result{}, err
			}
			artifactRoot = dir
		} else {
			artifactRoot = t.WorkspaceRoot
		}
		return t.encodeArtifacts(VerifyArtifacts(strings.NewReader(evidence), artifactRoot))
	case "kit", "arsenal", "codescan":
		return tools.Result{}, fmt.Errorf("%s reads a directory path, not inline evidence", t.Name)
	default:
		return tools.Result{}, fmt.Errorf("unknown analyzer kind %q", t.Kind)
	}

	return t.encode(report)
}

// encode renders a report as a tool result. A report is data, not prose, so
// the shape is identical whether the analyzer read a file or a directory.
func (t *AnalyzerTool) encodeWorkflow(plan WorkflowPlan) (tools.Result, error) {
	encoded, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	result := tools.Result{Executed: true, Output: string(encoded), Data: encoded}
	if plan.Verdict == "incomplete" {
		result.Error = "analysis incomplete; evidence was empty, malformed, or oversized"
	}
	return result, nil
}

func (t *AnalyzerTool) encodeCodeScan(report CodeScanReport) (tools.Result, error) {
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	result := tools.Result{Executed: true, Output: string(encoded), Data: encoded}
	if report.Verdict == "incomplete" {
		result.Error = "analysis incomplete; the source tree was empty, unreadable, or oversized"
	}
	return result, nil
}

func (t *AnalyzerTool) encodeArtifacts(report ArtifactReport) (tools.Result, error) {
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	result := tools.Result{Executed: true, Output: string(encoded), Data: encoded}
	if report.Verdict == "incomplete" {
		result.Error = "analysis incomplete; the artifact manifest was empty, malformed, or oversized"
	}
	return result, nil
}

func (t *AnalyzerTool) encodeOpplan(report OpplanReport) (tools.Result, error) {
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	result := tools.Result{Executed: true, Output: string(encoded), Data: encoded}
	if report.Verdict == "incomplete" {
		result.Error = "analysis incomplete; the OPPLAN was empty, malformed, or oversized"
	}
	return result, nil
}

func (t *AnalyzerTool) encode(report Report) (tools.Result, error) {
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	result := tools.Result{Executed: true, Output: string(encoded), Data: encoded}
	if report.Verdict == "incomplete" {
		result.Error = "analysis incomplete; evidence was empty, malformed, or oversized"
	}
	return result, nil
}

func (t *AnalyzerTool) resolveWorkspaceDir(path string) (string, error) {
	root := t.WorkspaceRoot
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absPath, err := filepath.Abs(filepath.Join(absRoot, path))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("path escapes the workspace")
	}
	return absPath, nil
}

func (t *AnalyzerTool) readWorkspaceFile(path string) (string, error) {
	root := t.WorkspaceRoot
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absPath, err := filepath.Abs(filepath.Join(absRoot, path))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("evidence path escapes the workspace")
	}
	file, err := os.Open(absPath)
	if err != nil {
		return "", fmt.Errorf("could not read evidence path: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxEvidenceBytes+1))
	if err != nil {
		return "", fmt.Errorf("could not read evidence path: %w", err)
	}
	return string(data), nil
}

// AgentsTool exposes the red-team roster to a running agent. It takes no
// arguments and returns the same JSON as `skinner redteam agents`.
type AgentsTool struct{}

// Spec implements tools.Tool.
func (t *AgentsTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "redteam_agents",
		Description: "Return the offline red-team agent roster: roles, system personas, kickoff tasks, handoffs, handoff contracts (inputs, outputs, acceptance), and bound analyzer tools.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
	}
}

// RequiresApproval implements tools.Tool.
func (t *AgentsTool) RequiresApproval() bool { return false }

// Execute implements tools.Tool.
func (t *AgentsTool) Execute(_ context.Context, _ json.RawMessage) (tools.Result, error) {
	encoded, err := json.MarshalIndent(Agents(), "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	return tools.Result{Executed: true, Output: string(encoded), Data: encoded}, nil
}

// RegisterTools registers every red-team analyzer plus the roster tool on the
// supplied registry. Names are stable so personas can name them directly.
func RegisterTools(registry *tools.Registry, workspaceRoot string) error {
	specs := []*AnalyzerTool{
		{Name: "redteam_recon", Kind: "recon", Description: "Offline passive attack-surface extraction: IPv4/IPv6 hosts, URLs, ports, domains, hashes, cleartext credentials, cloud metadata, and exposed admin/dev paths. No network access."},
		{Name: "redteam_surface", Kind: "surface", Description: "Offline offensive audit of a Dockerfile, Compose file, or Kubernetes manifest; checks per-stage users, base pinning, host namespaces, mounts, security context, capabilities, and plaintext secrets. Each finding names the exploitation primitive."},
		{Name: "redteam_sigma", Kind: "sigma", Description: "Offline Sigma rule audit: structural defects, detection blind spots, and ATT&CK coverage."},
		{Name: "redteam_yara", Kind: "yara", Description: "Offline YARA rule audit: structure, metadata hygiene, broad-condition noise, and ATT&CK coverage."},
		{Name: "redteam_opsec", Kind: "opsec", Description: "Offline OPSEC review of Skinner headless JSONL: repeated tooling, noisy volume, burst tempo, destructive and credential-theft signatures."},
		{Name: "redteam_plan", Kind: "plan", Description: "Offline engagement planner: maps ATT&CK techniques from evidence or a prior report to kill-chain phases and lab-safe actions; unknown techniques stay unmapped."},
		{Name: "redteam_phish", Kind: "phish", Description: "Offline audit of captured phishing artifacts: proxy-kit fingerprints, cross-origin credential forms, TLS downgrade, cookie passthrough, cloaking, obfuscated script, and capture drop points."},
		{Name: "redteam_arsenal", Kind: "arsenal", Description: "Offline inventory of a local offensive-tool collection: credential access, Kerberos and AD abuse, privilege escalation, lateral movement, C2 and tunneling, reverse shells, phishing, and scanning. Reads directory entries only; never executes, unpacks, or fetches a tool."},
		{Name: "redteam_detect", Kind: "detect", Description: "Offline hunt over captured host, network, and authentication telemetry: credential access, Kerberos/AD abuse, lateral movement, C2 and tunneling, reverse shells, phishing, persistence, discovery, password attacks, and scanning, each mapped to ATT&CK. Hits on one host or source are folded into an ordered incident timeline, and a failed-logon burst followed by a success is reported as a compromised account. Reports the rule, line, and a fixed indicator; never echoes a captured value. No network access."},
		{Name: "redteam_kit", Kind: "kit", Description: "Offline static profile of a suspect source tree: relay, cookie passthrough, form capture, script injection, TLS downgrade, obfuscation, and build footprint. Reads files only, skips symlinks, and reports file/byte caps as gaps; never builds, runs, or touches the network."},
		{Name: "redteam_creds", Kind: "creds", Description: "Offline credential-exposure triage of captured evidence: classifies exposed secret types by format (cloud/provider keys, headers, cookies, tokens, URLs, configuration) and names rotation and containment steps. Reports class, line, and count; never echoes a secret value. No network access."},
		{Name: "redteam_gate", Kind: "gate", Description: "Offline seven-question finding gate derived from Decepticon verifier methodology: scope, impact, PoC proof, severity/eligibility calibration, reproducibility, duplicate/prior-art evidence, and title quality. Reports missing evidence as gaps; never contacts targets or confirms duplicates."},
		{Name: "redteam_workflow", Kind: "workflow", Description: "Offline engagement workflow planner derived from Decepticon catalog (red-team/bug-bounty/pentest): emits staged objectives with dependencies, required artifacts, and guardrails. Planning metadata only; does not authorize targets or actions."},
		{Name: "redteam_opplan", Kind: "opplan", Description: "Offline OPPLAN validator and battle-tracker derived from Decepticon: validates objective/fact ids, statuses, dependencies, workflow-stage bindings, and evidence requirements, then computes the ready frontier and next objective. Planning metadata only; never dispatches an objective or contacts a target."},
		{Name: "redteam_codescan", Kind: "codescan", Description: "Offline source-to-sink prefilter derived from Decepticon sandbox-scanner: ranks workspace source files by sink shape and source reachability. Reports paths, lines, and scores only; never returns a snippet, executes code, or fetches anything."},
		{Name: "redteam_artifacts", Kind: "artifacts", Description: "Offline artifact-registry verification derived from Decepticon: validates an engagement artifact manifest, then checks each workspace file size and SHA-256 without following symlinks or executing anything. A match proves consistency, not authorship."},
	}
	for _, spec := range specs {
		spec.WorkspaceRoot = workspaceRoot
		spec.SameToolLimit = DefaultSameToolLimit
		spec.TotalToolLimit = DefaultTotalToolLimit
		if err := registry.Register(spec); err != nil {
			return err
		}
	}
	if err := registry.Register(&PipelineTool{WorkspaceRoot: workspaceRoot}); err != nil {
		return err
	}
	if err := registry.Register(&HandoffTool{}); err != nil {
		return err
	}
	return registry.Register(&AgentsTool{})
}
