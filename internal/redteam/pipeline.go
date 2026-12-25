package redteam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mevarx/Skinner/internal/tools"
)

const (
	defaultPipelineMaxParallel = 4
	maxPipelineMaxParallel     = 16
)

// PipelineOptions bounds and informs deterministic OPPLAN handoff planning.
type PipelineOptions struct {
	MaxParallel       int `json:"max_parallel,omitempty"`
	VerifiedFindings  int `json:"verified_findings,omitempty"`
	CandidateFindings int `json:"candidate_findings,omitempty"`
}

// PipelineTask is one ready-to-delegate specialist, verifier, or scribe unit.
type PipelineTask struct {
	ObjectiveID        string          `json:"objective_id,omitempty"`
	Role               string          `json:"role"`
	Mode               string          `json:"mode"`
	Phase              string          `json:"phase,omitempty"`
	Priority           int             `json:"priority,omitempty"`
	Title              string          `json:"title,omitempty"`
	Task               string          `json:"task"`
	Tools              []string        `json:"tools,omitempty"`
	AcceptanceCriteria []string        `json:"acceptance_criteria,omitempty"`
	ResultSchema       json.RawMessage `json:"result_schema,omitempty"`
}

// PipelinePlan is the deterministic OPPLAN -> Specialist -> Verifier -> Scribe
// handoff plan. It never executes objectives or contacts any target.
type PipelinePlan struct {
	Check                   string         `json:"check"`
	Verdict                 string         `json:"verdict"`
	Engagement              string         `json:"engagement,omitempty"`
	Progress                OpplanProgress `json:"progress"`
	DelegationTasks         []PipelineTask `json:"delegation_tasks"`
	VerificationTasks       []PipelineTask `json:"verification_tasks"`
	ReplanTasks             []PipelineTask `json:"replan_tasks"`
	ScribeReady             bool           `json:"scribe_ready"`
	ScribeTask              *PipelineTask  `json:"scribe_task,omitempty"`
	DelegateParallelPayload map[string]any `json:"delegate_parallel_payload,omitempty"`
	Findings                []Finding      `json:"findings"`
	Gaps                    []string       `json:"gaps,omitempty"`
	Notes                   []string       `json:"notes,omitempty"`
}

// BuildPipeline parses and validates an OPPLAN document offline, maps ready
// objectives to specialist personas, builds verifier tasks for completed
// objectives with findings or evidence references and for remaining candidate
// ledger findings, queues replan tasks for blocked objectives, and signals when
// the scribe can produce the final engagement report.
func BuildPipeline(in io.Reader, opts PipelineOptions) PipelinePlan {
	plan := PipelinePlan{
		Check:             "pipeline",
		DelegationTasks:   []PipelineTask{},
		VerificationTasks: []PipelineTask{},
		ReplanTasks:       []PipelineTask{},
		Findings:          []Finding{},
	}

	if opts.VerifiedFindings < 0 {
		opts.VerifiedFindings = 0
	}
	if opts.CandidateFindings < 0 {
		opts.CandidateFindings = 0
	}

	maxParallel := opts.MaxParallel
	if maxParallel <= 0 {
		maxParallel = defaultPipelineMaxParallel
	}
	if maxParallel > maxPipelineMaxParallel {
		maxParallel = maxPipelineMaxParallel
	}

	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		plan.Gaps = []string{err.Error()}
		plan.Verdict = "incomplete"
		return plan
	}

	opplanReport := AuditOpplan(strings.NewReader(raw))
	plan.Engagement = opplanReport.Engagement
	plan.Progress = opplanReport.Progress
	plan.Findings = opplanReport.Findings
	if opplanReport.Verdict == "incomplete" {
		plan.Gaps = opplanReport.Gaps
		plan.Verdict = "incomplete"
		return plan
	}

	doc, err := parseOpplan(raw)
	if err != nil {
		plan.Gaps = []string{"evidence is not valid OPPLAN JSON: " + err.Error()}
		plan.Verdict = "incomplete"
		return plan
	}

	byID := make(map[string]OpplanObjective, len(doc.Objectives))
	for _, obj := range doc.Objectives {
		byID[obj.ID] = obj
	}
	factsByID := make(map[string]OpplanFact, len(doc.Facts))
	for _, fact := range doc.Facts {
		factsByID[fact.ID] = fact
	}

	for _, readyID := range opplanReport.Ready {
		if len(plan.DelegationTasks) >= maxParallel {
			plan.Notes = append(plan.Notes, fmt.Sprintf("delegation tasks capped at max_parallel=%d; %d ready objectives deferred", maxParallel, len(opplanReport.Ready)-maxParallel))
			break
		}
		obj, ok := byID[readyID]
		if !ok {
			continue
		}
		role := mapObjectiveRole(obj)
		var agentTools []string
		if agent, found := Lookup(role); found {
			agentTools = append([]string(nil), agent.Tools...)
		}
		plan.DelegationTasks = append(plan.DelegationTasks, PipelineTask{
			ObjectiveID:        obj.ID,
			Role:               role,
			Mode:               "read_only",
			Phase:              normalizeOpplanPhase(obj.Phase),
			Priority:           obj.Priority,
			Title:              obj.Title,
			Task:               formatSpecialistTask(obj),
			Tools:              agentTools,
			AcceptanceCriteria: append([]string(nil), obj.AcceptanceCriteria...),
			ResultSchema:       ResultSchemaFor(role),
		})
	}

	var verifierTools []string
	if verifier, ok := Lookup("verifier"); ok {
		verifierTools = append([]string(nil), verifier.Tools...)
	}

	completedCandidates := make([]OpplanObjective, 0)
	allNonReportingTerminal := true
	nonReportingCount := 0
	for _, obj := range doc.Objectives {
		phase := normalizeOpplanPhase(obj.Phase)
		status := normalizeOpplanStatus(obj.Status)
		if phase != "reporting" && strings.ToLower(strings.TrimSpace(obj.WorkflowStage)) != "report" {
			nonReportingCount++
			if !opplanTerminalStatuses[status] {
				allNonReportingTerminal = false
			}
		}
		if status == "completed" && (obj.Outcome == "finding" || len(obj.EvidenceRefs) > 0) {
			completedCandidates = append(completedCandidates, obj)
		}
	}

	sort.Slice(completedCandidates, func(i, j int) bool {
		if completedCandidates[i].Priority != completedCandidates[j].Priority {
			return completedCandidates[i].Priority < completedCandidates[j].Priority
		}
		return completedCandidates[i].ID < completedCandidates[j].ID
	})

	for _, obj := range completedCandidates {
		plan.VerificationTasks = append(plan.VerificationTasks, PipelineTask{
			ObjectiveID:        obj.ID,
			Role:               "verifier",
			Mode:               "read_only",
			Phase:              normalizeOpplanPhase(obj.Phase),
			Priority:           obj.Priority,
			Title:              obj.Title,
			Task:               formatVerifierTask(obj),
			Tools:              append([]string(nil), verifierTools...),
			AcceptanceCriteria: []string{"Run redteam_gate on the finding record", "Run redteam_artifacts on cited evidence manifests", "Record verified, false_positive, or unverified without altering original evidence"},
			ResultSchema:       ResultSchemaFor("verifier"),
		})
	}

	if opts.CandidateFindings > 0 {
		plan.VerificationTasks = append(plan.VerificationTasks, PipelineTask{
			Role:  "verifier",
			Mode:  "read_only",
			Phase: "verify",
			Title: "Verify candidate ledger findings",
			Task:  fmt.Sprintf("Verify %d candidate finding(s) from the engagement ledger before reporting. Query redteam_ledger_query for candidate findings, apply redteam_gate to each claim and its evidence, verify cited manifests with redteam_artifacts, and return each verdict (verified, false_positive, or unverified) so the orchestrator can persist it with redteam_ledger_record without rewriting producer evidence or reproducing secret values.", opts.CandidateFindings),
			Tools: append([]string(nil), verifierTools...),
			AcceptanceCriteria: []string{
				"Every candidate finding has a gate verdict and ledger status",
				"Candidate count is resolved before scribe reporting",
				"Producer evidence is never rewritten and no secret value is reproduced",
			},
			ResultSchema: ResultSchemaFor("verifier"),
		})
	}

	blocked := make([]OpplanObjective, 0)
	for _, obj := range doc.Objectives {
		if normalizeOpplanStatus(obj.Status) == "blocked" {
			blocked = append(blocked, obj)
		}
	}
	sort.Slice(blocked, func(i, j int) bool {
		if blocked[i].Priority != blocked[j].Priority {
			return blocked[i].Priority < blocked[j].Priority
		}
		return blocked[i].ID < blocked[j].ID
	})
	for _, obj := range blocked {
		if len(plan.ReplanTasks) >= maxParallel {
			plan.Notes = append(plan.Notes, fmt.Sprintf("replan tasks capped at max_parallel=%d; %d blocked objectives deferred", maxParallel, len(blocked)-maxParallel))
			break
		}
		role := mapObjectiveRole(obj)
		var agentTools []string
		if agent, found := Lookup(role); found {
			agentTools = append([]string(nil), agent.Tools...)
		}
		plan.ReplanTasks = append(plan.ReplanTasks, PipelineTask{
			ObjectiveID: obj.ID,
			Role:        role,
			Mode:        "read_only",
			Phase:       normalizeOpplanPhase(obj.Phase),
			Priority:    obj.Priority,
			Title:       obj.Title,
			Task:        formatBlockedTask(obj, byID, factsByID),
			Tools:       agentTools,
			AcceptanceCriteria: []string{
				"Name the missing evidence, prerequisite, or unverified fact blocking the objective",
				"Propose the smallest offline next action or recommend cancelling the objective",
				"Do not mark the objective complete without evidence or contact a target",
			},
			ResultSchema: ResultSchemaFor(role),
		})
	}

	hasUnprovenBlocker := false
	for _, f := range opplanReport.Findings {
		if f.Rule == "opplan-completed-unproven" {
			hasUnprovenBlocker = true
			break
		}
	}
	hasVerificationBlocker := hasUnprovenBlocker || opts.CandidateFindings > 0

	if nonReportingCount > 0 && allNonReportingTerminal && !hasVerificationBlocker {
		plan.ScribeReady = true
		var scribeTools []string
		if scribe, ok := Lookup("scribe"); ok {
			scribeTools = append([]string(nil), scribe.Tools...)
		}
		taskText := fmt.Sprintf("Assemble the final engagement report for %q using verified findings (%d verified, %d candidate), run redteam_gate and redteam_artifacts before finalizing, and produce the defender handoff without secret values.",
			plan.Engagement, opts.VerifiedFindings, opts.CandidateFindings)
		plan.ScribeTask = &PipelineTask{
			Role:  "scribe",
			Mode:  "read_only",
			Phase: "reporting",
			Title: "Assemble final engagement report",
			Task:  taskText,
			Tools: scribeTools,
			AcceptanceCriteria: []string{
				"Include Scope, Evidence Reviewed, Findings, Validated versus Theorized, Defender Handoff, Open Questions",
				"Confirm zero raw secrets in output",
				"Confirm every cited artifact matches its digest via redteam_artifacts",
			},
			ResultSchema: ResultSchemaFor("scribe"),
		}
	} else if nonReportingCount > 0 && allNonReportingTerminal && hasVerificationBlocker {
		plan.Notes = append(plan.Notes, "scribe deferred: verification blockers remain (unproven completed objectives or unverified candidate findings)")
	}

	parallelTasks := make([]map[string]any, 0, len(plan.DelegationTasks))
	for _, task := range plan.DelegationTasks {
		parallelTasks = append(parallelTasks, delegateEntry(task.Role, task.Task, task.ResultSchema))
	}
	plan.DelegateParallelPayload = map[string]any{"tasks": parallelTasks}

	plan.Notes = append(plan.Notes,
		"pipeline plan generated offline from OPPLAN; no objective was dispatched and no target was contacted",
	)

	switch {
	case len(plan.Gaps) > 0:
		plan.Verdict = "incomplete"
	case len(plan.DelegationTasks) > 0 || len(plan.VerificationTasks) > 0 || len(plan.ReplanTasks) > 0 || plan.ScribeReady || len(plan.Findings) > 0:
		plan.Verdict = "actionable"
	default:
		plan.Verdict = "clear"
	}
	return plan
}

func mapObjectiveRole(obj OpplanObjective) string {
	if owner := strings.TrimSpace(obj.Owner); owner != "" {
		if agent, ok := Lookup(owner); ok {
			return agent.Name
		}
	}
	for _, candidate := range []string{obj.WorkflowStage, obj.Phase} {
		if role, ok := mapStageOrPhaseRole(candidate); ok {
			return role
		}
	}
	for _, technique := range obj.MITRE {
		if role := techniqueRole(technique); role != "" {
			return role
		}
	}
	return "exploit"
}

func mapStageOrPhaseRole(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "recon", "reconnaissance", "scope", "discover":
		return "recon", true
	case "surface":
		return "surface", true
	case "detection":
		return "detection", true
	case "phishing", "phish":
		return "phishing", true
	case "kit":
		return "kit", true
	case "arsenal":
		return "arsenal", true
	case "creds", "credential-access", "credential_access":
		return "creds", true
	case "opsec":
		return "opsec", true
	case "initial-access", "initial_access",
		"post-exploit", "post_exploit", "post-exploitation",
		"c2", "command-and-control", "command_and_control",
		"exfiltration", "prove", "validate", "assess":
		return "exploit", true
	case "verify":
		return "verifier", true
	case "reporting", "report":
		return "scribe", true
	default:
		return "", false
	}
}

func formatSpecialistTask(obj OpplanObjective) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Objective %s [%s]: %s", obj.ID, normalizeOpplanPhase(obj.Phase), strings.TrimSpace(obj.Title))
	if obj.WorkflowStage != "" {
		fmt.Fprintf(&b, " (stage: %s)", obj.WorkflowStage)
	}
	b.WriteString(". Stay offline and read-only; do not contact live targets or reproduce secret values.")
	if len(obj.AcceptanceCriteria) > 0 {
		b.WriteString(" Acceptance criteria: ")
		b.WriteString(strings.Join(obj.AcceptanceCriteria, "; "))
		b.WriteString(".")
	}
	return b.String()
}

func formatBlockedTask(obj OpplanObjective, byID map[string]OpplanObjective, facts map[string]OpplanFact) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Objective %s [%s]: %s is blocked. Investigate the blocker offline and produce a replan: name the missing evidence, prerequisite, or unverified fact that must be resolved and the smallest next action that unblocks or cancels the objective.", obj.ID, normalizeOpplanPhase(obj.Phase), strings.TrimSpace(obj.Title))
	if len(obj.BlockedBy) > 0 {
		fmt.Fprintf(&b, " Blocked by: %s.", strings.Join(obj.BlockedBy, ", "))
	}
	if len(obj.AnyOf) > 0 {
		groups := make([]string, 0, len(obj.AnyOf))
		for _, group := range obj.AnyOf {
			groups = append(groups, strings.Join(group, "|"))
		}
		fmt.Fprintf(&b, " Requires any of: %s.", strings.Join(groups, "; "))
	}
	if len(obj.RequiredFactIDs) > 0 {
		factsText := make([]string, 0, len(obj.RequiredFactIDs))
		for _, id := range obj.RequiredFactIDs {
			state := "missing"
			if fact, ok := facts[id]; ok {
				if fact.Verified {
					state = "verified"
				} else {
					state = "unverified"
				}
			}
			factsText = append(factsText, id+" ("+state+")")
		}
		fmt.Fprintf(&b, " Required facts: %s.", strings.Join(factsText, ", "))
	}
	for _, dep := range obj.BlockedBy {
		if target, ok := byID[dep]; ok {
			fmt.Fprintf(&b, " Dependency %s is %s.", dep, normalizeOpplanStatus(target.Status))
		}
	}
	b.WriteString(" Do not contact targets, run exploits, replay credentials, mark the objective complete, or reproduce secret values.")
	return b.String()
}

func formatVerifierTask(obj OpplanObjective) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Independently verify completed objective %s (%s). Run redteam_gate on the finding record and redteam_artifacts on its evidence", obj.ID, strings.TrimSpace(obj.Title))
	if len(obj.EvidenceRefs) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(obj.EvidenceRefs, ", "))
	}
	b.WriteString(". Record verified, false_positive, or unverified without altering original evidence or reproducing secrets.")
	return b.String()
}

// PipelineTool exposes BuildPipeline as a read-only native Skinner tool.
type PipelineTool struct {
	WorkspaceRoot string
}

// Spec implements tools.Tool.
func (t *PipelineTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "redteam_pipeline",
		Description: "Build a deterministic offline OPPLAN -> Specialist -> Verifier -> Scribe delegation plan with role result schemas and a delegate_parallel payload, verifier tasks for completed and candidate findings, and replan tasks for blocked objectives. Read-only; never dispatches objectives or contacts targets.",
		Parameters: json.RawMessage(`{
			"type": "object",
			"properties": {
				"evidence": {"type": "string", "description": "Inline OPPLAN JSON document."},
				"path": {"type": "string", "description": "Workspace-relative path to the OPPLAN JSON file."},
				"max_parallel": {"type": "integer", "minimum": 1, "maximum": 16, "description": "Maximum specialist tasks in the delegation batch; defaults to 4."},
				"verified_findings": {"type": "integer", "minimum": 0, "description": "Optional count of verified findings from the ledger."},
				"candidate_findings": {"type": "integer", "minimum": 0, "description": "Optional count of unverified candidate findings from the ledger."}
			}
		}`),
	}
}

// RequiresApproval implements tools.Tool.
func (t *PipelineTool) RequiresApproval() bool { return false }

// ReadOnly implements the harness read-only marker so read_only subagents can
// call the pipeline planner.
func (t *PipelineTool) ReadOnly() bool { return true }

// Execute implements tools.Tool.
func (t *PipelineTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	var in struct {
		Evidence          string `json:"evidence"`
		Path              string `json:"path"`
		MaxParallel       int    `json:"max_parallel"`
		VerifiedFindings  int    `json:"verified_findings"`
		CandidateFindings int    `json:"candidate_findings"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return tools.Result{}, fmt.Errorf("invalid redteam_pipeline arguments: %w", err)
		}
	}

	evidence := in.Evidence
	if strings.TrimSpace(evidence) == "" && strings.TrimSpace(in.Path) != "" {
		data, err := readPipelineWorkspaceFile(t.WorkspaceRoot, in.Path)
		if err != nil {
			return tools.Result{}, err
		}
		evidence = data
	}
	if strings.TrimSpace(evidence) == "" {
		return tools.Result{}, errors.New("redteam_pipeline needs evidence or a workspace path")
	}

	plan := BuildPipeline(strings.NewReader(evidence), PipelineOptions{
		MaxParallel:       in.MaxParallel,
		VerifiedFindings:  in.VerifiedFindings,
		CandidateFindings: in.CandidateFindings,
	})
	encoded, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	result := tools.Result{Executed: true, Output: string(encoded), Data: encoded}
	if plan.Verdict == "incomplete" {
		result.Error = "pipeline incomplete; the OPPLAN was empty, malformed, or oversized"
	}
	return result, nil
}

func readPipelineWorkspaceFile(workspaceRoot, path string) (string, error) {
	root := workspaceRoot
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("could not resolve workspace root: %w", err)
	}
	absPath, err := filepath.Abs(filepath.Join(absRoot, path))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("evidence path escapes the workspace")
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return "", fmt.Errorf("could not read evidence path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("evidence path must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("evidence path must be a regular file")
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("could not resolve evidence path: %w", err)
	}
	realRel, err := filepath.Rel(realRoot, realPath)
	if err != nil || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) || filepath.IsAbs(realRel) {
		return "", errors.New("evidence path escapes the workspace")
	}
	file, err := os.Open(realPath)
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
