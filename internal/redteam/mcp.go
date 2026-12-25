package redteam

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mevarx/Skinner/internal/version"
)

const mcpProtocolVersion = "2024-11-05"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

var mcpTools = []mcpToolDef{
	{
		Name:        "redteam_recon",
		Description: "Offline passive attack-surface extraction: hosts, URLs, ports, domains, hashes, and high-signal exposures. No network access.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Captured log lines, HTTP responses, or JSONL telemetry (max 256 KiB)."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_surface",
		Description: "Offline offensive audit of Dockerfiles, Compose files, and Kubernetes manifests; each finding names the exploitation primitive.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"manifest": map[string]any{"type": "string", "description": "Dockerfile or container manifest content."},
				"kind":     map[string]any{"type": "string", "description": "Optional target kind: auto, dockerfile, compose, or k8s."},
			},
			"required": []string{"manifest"},
		},
	},
	{
		Name:        "redteam_sigma",
		Description: "Offline Sigma rule audit: structural defects, detection blind spots, and ATT&CK coverage.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule": map[string]any{"type": "string", "description": "Sigma YAML rule content."},
			},
			"required": []string{"rule"},
		},
	},
	{
		Name:        "redteam_yara",
		Description: "Offline YARA rule audit: structure, metadata hygiene, broad-condition noise, and ATT&CK coverage.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule": map[string]any{"type": "string", "description": "YARA rule content."},
			},
			"required": []string{"rule"},
		},
	},
	{
		Name:        "redteam_opsec",
		Description: "Offline OPSEC review of Skinner headless JSONL: repeated tooling, noisy volume, burst tempo, destructive and credential-theft signatures.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence":         map[string]any{"type": "string", "description": "Skinner headless JSONL tool_result events (max 256 KiB)."},
				"same_tool_limit":  map[string]any{"type": "integer", "minimum": 1},
				"total_tool_limit": map[string]any{"type": "integer", "minimum": 1},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_plan",
		Description: "Offline engagement planner: extracts ATT&CK technique IDs from evidence or a prior report and orders operator actions by kill-chain phase.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Raw evidence or a previous redteam JSON report."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_phish",
		Description: "Offline audit of captured phishing artifacts: proxy-kit fingerprints, cross-origin credential forms, TLS downgrade, cookie passthrough, cloaking, obfuscated script, and capture drop points. Never fetches the page.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Captured phishing page source, HTTP headers, or proxy log (max 256 KiB)."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_creds",
		Description: "Offline credential-exposure triage of captured evidence: classifies exposed secret types by format and names rotation and containment steps. Never echoes a secret value.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Captured auth logs, HTTP headers, session captures, or configuration (max 256 KiB)."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_arsenal",
		Description: "Offline inventory of a local offensive-tool collection: credential access, Kerberos and AD abuse, privilege escalation, lateral movement, C2 and tunneling, reverse shells, phishing, and scanning. Reads directory entries only; never executes, unpacks, or fetches a tool.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "Directory of the tool collection."},
			},
			"required": []string{"path"},
		},
	},
	{
		Name:        "redteam_detect",
		Description: "Offline hunt over captured host, network, and authentication telemetry: credential access, Kerberos/AD abuse, lateral movement, C2 and tunneling, reverse shells, phishing, persistence, discovery, password attacks, and scanning, each mapped to ATT&CK. Hits on one host or source are folded into an ordered incident timeline, and a failed-logon burst followed by a success is reported as a compromised account. Reports the rule, line, and a fixed indicator; never echoes a captured value.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Captured host, network, or authentication telemetry."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_kit",
		Description: "Offline static profile of a suspect source tree: relay, cookie passthrough, form capture, script injection, TLS downgrade, obfuscation, and build footprint. Reads files only; never builds, runs, or fetches the tree.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "Directory of the suspect source tree."},
			},
			"required": []string{"path"},
		},
	},
	{
		Name:        "redteam_gate",
		Description: "Offline seven-question finding gate derived from Decepticon verifier methodology: scope, impact, PoC proof, severity/eligibility calibration, reproducibility, duplicate/prior-art evidence, and title quality. Reports missing evidence as gaps; never contacts targets or confirms duplicates.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Finding/report record (max 256 KiB)."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_workflow",
		Description: "Offline engagement workflow planner derived from Decepticon catalog (red-team/bug-bounty/pentest): staged objectives with dependencies, required artifacts, and guardrails. Planning metadata only; does not authorize targets or actions.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Objective or engagement brief plus scope/constraints."},
				"kind":     map[string]any{"type": "string", "enum": []string{"auto", "red-team", "bug-bounty", "pentest"}, "description": "Engagement kind; defaults to auto-detect."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_opplan",
		Description: "Offline OPPLAN validator and battle-tracker derived from Decepticon: validates objectives, facts, dependencies, workflow-stage bindings, and evidence requirements, then computes the ready frontier. Planning metadata only; never dispatches work.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "OPPLAN JSON document (max 256 KiB)."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_codescan",
		Description: "Offline source-to-sink prefilter derived from Decepticon sandbox-scanner: ranks source files by sink shape and source reachability. Returns paths, lines, and scores only; never a snippet or matched value.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":       map[string]any{"type": "string", "description": "Source directory to rank."},
				"extensions": map[string]any{"type": "string", "description": "Optional comma-separated extension list."},
				"max_files":  map[string]any{"type": "integer", "minimum": 1},
				"max_hits":   map[string]any{"type": "integer", "minimum": 1},
			},
			"required": []string{"path"},
		},
	},
	{
		Name:        "redteam_artifacts",
		Description: "Offline artifact-registry verification derived from Decepticon: validates an engagement artifact manifest (ids, paths, kinds, statuses, severity, sha256) and reports structure defects. File bytes are not read over MCP; the native tool verifies workspace files.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence": map[string]any{"type": "string", "description": "Artifact manifest JSON (max 256 KiB)."},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_pipeline",
		Description: "Offline OPPLAN to specialist, verifier, and scribe handoff planner: maps ready objectives to persona roles, emits a delegate_parallel payload with role result schemas, queues verifier tasks for completed findings and candidate ledger findings, emits replan tasks for blocked objectives, and reports when scribe reporting is ready. Planning metadata only; never dispatches work.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"evidence":           map[string]any{"type": "string", "description": "OPPLAN JSON document (max 256 KiB)."},
				"max_parallel":       map[string]any{"type": "integer", "minimum": 1, "maximum": 16},
				"verified_findings":  map[string]any{"type": "integer", "minimum": 0},
				"candidate_findings": map[string]any{"type": "integer", "minimum": 0},
			},
			"required": []string{"evidence"},
		},
	},
	{
		Name:        "redteam_handoff",
		Description: "Build offline role-bound delegation payloads for one or more red-team roles, including each role's handoff contract and JSON result schema. Planning metadata only; never dispatches workers or contacts targets.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tasks": map[string]any{
					"type":     "array",
					"minItems": 1,
					"maxItems": 16,
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"role":          map[string]any{"type": "string"},
							"task":          map[string]any{"type": "string"},
							"objective_id":  map[string]any{"type": "string"},
							"evidence_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						},
						"required": []string{"role", "task"},
					},
				},
				"mode": map[string]any{"type": "string", "enum": []string{"read_only"}},
			},
			"required": []string{"tasks"},
		},
	},
	{
		Name:        "redteam_agents",
		Description: "Return the offline red-team agent roster: roles, phases, ready-to-paste prompts, bound analyzer tools, and handoff contracts.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
}

// ServeMCP runs a read-only stdio MCP server exposing the red-team analyzers
// and the agent roster.
func ServeMCP(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64<<10), MaxEvidenceBytes+64<<10)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			if err := enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			}); err != nil {
				return err
			}
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			// Notification; no response expected.
			continue
		}
		if err := enc.Encode(handleMCPRequest(req)); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func handleMCPRequest(req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "skinner-redteam", "version": version.Version},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": mcpTools}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: "invalid params"}
			return resp
		}
		result, err := callMCPTool(params.Name, params.Arguments)
		if err != nil {
			resp.Error = &rpcError{Code: -32602, Message: err.Error()}
			return resp
		}
		resp.Result = result
	default:
		resp.Error = &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)}
	}
	return resp
}

func callMCPTool(name string, args map[string]any) (map[string]any, error) {
	strArg := func(key string) string {
		if args == nil {
			return ""
		}
		v, _ := args[key].(string)
		return v
	}

	var payload any
	switch name {
	case "redteam_recon":
		payload = Recon(strings.NewReader(strArg("evidence")))
	case "redteam_surface":
		payload = AuditSurface(strings.NewReader(strArg("manifest")), strArg("kind"))
	case "redteam_sigma":
		payload = LintSigma(strings.NewReader(strArg("rule")))
	case "redteam_yara":
		payload = LintYARA(strings.NewReader(strArg("rule")))
	case "redteam_opsec":
		sameLimit, totalLimit := DefaultSameToolLimit, DefaultTotalToolLimit
		if n, ok := args["same_tool_limit"].(float64); ok {
			sameLimit = int(n)
		}
		if n, ok := args["total_tool_limit"].(float64); ok {
			totalLimit = int(n)
		}
		payload = ReviewOpsec(strings.NewReader(strArg("evidence")), sameLimit, totalLimit)
	case "redteam_plan":
		payload = Plan(strings.NewReader(strArg("evidence")))
	case "redteam_phish":
		payload = AuditPhish(strings.NewReader(strArg("evidence")))
	case "redteam_creds":
		payload = AuditCreds(strings.NewReader(strArg("evidence")))
	case "redteam_detect":
		payload = AuditDetect(strings.NewReader(strArg("evidence")))
	case "redteam_kit":
		if strArg("path") == "" {
			return nil, fmt.Errorf("redteam_kit needs a directory path")
		}
		payload = AuditKit(strArg("path"))
	case "redteam_arsenal":
		if strArg("path") == "" {
			return nil, fmt.Errorf("redteam_arsenal needs a directory path")
		}
		payload = AuditArsenal(strArg("path"))
	case "redteam_gate":
		payload = AuditGate(strings.NewReader(strArg("evidence")))
	case "redteam_workflow":
		payload = AuditWorkflowKind(strings.NewReader(strArg("evidence")), strArg("kind"))
	case "redteam_opplan":
		payload = AuditOpplan(strings.NewReader(strArg("evidence")))
	case "redteam_codescan":
		if strArg("path") == "" {
			return nil, fmt.Errorf("redteam_codescan needs a directory path")
		}
		opts := CodeScanOptions{Extensions: strArg("extensions")}
		if n, ok := args["max_files"].(float64); ok {
			opts.MaxFiles = int(n)
		}
		if n, ok := args["max_hits"].(float64); ok {
			opts.MaxHits = int(n)
		}
		payload = ScanSourceTree(strArg("path"), opts)
	case "redteam_artifacts":
		payload = VerifyArtifacts(strings.NewReader(strArg("evidence")), "")
	case "redteam_pipeline":
		opts := PipelineOptions{}
		if n, ok := args["max_parallel"].(float64); ok {
			opts.MaxParallel = int(n)
		}
		if n, ok := args["verified_findings"].(float64); ok {
			opts.VerifiedFindings = int(n)
		}
		if n, ok := args["candidate_findings"].(float64); ok {
			opts.CandidateFindings = int(n)
		}
		payload = BuildPipeline(strings.NewReader(strArg("evidence")), opts)
	case "redteam_handoff":
		var in struct {
			Tasks []HandoffRequest `json:"tasks"`
			Mode  string           `json:"mode"`
		}
		raw, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, fmt.Errorf("invalid redteam_handoff arguments: %w", err)
		}
		payload = buildHandoffPlan(in.Tasks, in.Mode)
	case "redteam_agents":
		payload = Agents()
	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}

	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	isError := false
	switch v := payload.(type) {
	case Report:
		isError = v.Verdict == "incomplete"
	case WorkflowPlan:
		isError = v.Verdict == "incomplete"
	case OpplanReport:
		isError = v.Verdict == "incomplete"
	case CodeScanReport:
		isError = v.Verdict == "incomplete"
	case ArtifactReport:
		isError = v.Verdict == "incomplete"
	case PipelinePlan:
		isError = v.Verdict == "incomplete"
	case HandoffPlan:
		isError = v.Verdict == "incomplete"
	}
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": string(encoded)},
		},
		"isError": isError,
	}, nil
}
