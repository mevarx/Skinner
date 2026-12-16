package redteam

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// OpplanReport is the deterministic result of reviewing an OPPLAN document.
// It validates the plan as data: it never dispatches an objective, contacts a
// target, or claims that an objective was executed.
type OpplanReport struct {
	Check         string         `json:"check"`
	Verdict       string         `json:"verdict"`
	Engagement    string         `json:"engagement,omitempty"`
	ThreatProfile string         `json:"threat_profile,omitempty"`
	Objectives    int            `json:"objectives"`
	Progress      OpplanProgress `json:"progress"`
	Ready         []string       `json:"ready"`
	Next          *OpplanNext    `json:"next,omitempty"`
	Rows          []OpplanRow    `json:"rows"`
	Findings      []Finding      `json:"findings"`
	Gaps          []string       `json:"gaps,omitempty"`
	Notes         []string       `json:"notes,omitempty"`
}

// OpplanProgress counts objectives by lifecycle state.
type OpplanProgress struct {
	Completed  int `json:"completed"`
	Blocked    int `json:"blocked"`
	InProgress int `json:"in-progress"`
	Pending    int `json:"pending"`
	Cancelled  int `json:"cancelled"`
	Total      int `json:"total"`
}

// OpplanRow is one bounded status-table row. It carries no evidence body and no
// secret value; description and notes are intentionally omitted.
type OpplanRow struct {
	ID            string `json:"id"`
	Phase         string `json:"phase,omitempty"`
	Title         string `json:"title,omitempty"`
	Status        string `json:"status"`
	Priority      int    `json:"priority,omitempty"`
	Owner         string `json:"owner,omitempty"`
	WorkflowStage string `json:"workflow_stage,omitempty"`
	Blocked       bool   `json:"blocked,omitempty"`
}

// OpplanNext is the highest-priority ready objective shown to an operator.
type OpplanNext struct {
	ID                 string   `json:"id"`
	Title              string   `json:"title"`
	Phase              string   `json:"phase"`
	Priority           int      `json:"priority"`
	Owner              string   `json:"owner,omitempty"`
	WorkflowStage      string   `json:"workflow_stage,omitempty"`
	AcceptanceCriteria []string `json:"acceptance_criteria,omitempty"`
}

// OpplanObjective mirrors the offline subset of Decepticon's OPPLAN objective
// contract. Unknown JSON fields are ignored so a plan produced by a newer
// version still validates.
type OpplanObjective struct {
	ID                 string     `json:"id"`
	Phase              string     `json:"phase"`
	WorkflowStage      string     `json:"workflow_stage,omitempty"`
	Title              string     `json:"title"`
	Description        string     `json:"description,omitempty"`
	AcceptanceCriteria []string   `json:"acceptance_criteria,omitempty"`
	Priority           int        `json:"priority"`
	Status             string     `json:"status,omitempty"`
	Outcome            string     `json:"outcome,omitempty"`
	MITRE              []string   `json:"mitre,omitempty"`
	OPSEC              string     `json:"opsec,omitempty"`
	C2Tier             string     `json:"c2_tier,omitempty"`
	BlockedBy          []string   `json:"blocked_by,omitempty"`
	AnyOf              [][]string `json:"any_of,omitempty"`
	RequiredFactIDs    []string   `json:"required_fact_ids,omitempty"`
	EvidenceRefs       []string   `json:"evidence_refs,omitempty"`
	ParentID           string     `json:"parent_id,omitempty"`
	Owner              string     `json:"owner,omitempty"`
	Notes              string     `json:"notes,omitempty"`
}

// OpplanFact is a plan fact an objective can depend on. A verified fact must
// carry evidence, and a completed objective that depends on it is refused while
// the fact is unverified.
type OpplanFact struct {
	ID           string   `json:"id"`
	Statement    string   `json:"statement"`
	Verified     bool     `json:"verified"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	ProducerID   string   `json:"producer_id,omitempty"`
}

type opplanDocument struct {
	Engagement    string            `json:"engagement"`
	ThreatProfile string            `json:"threat_profile"`
	Objectives    []OpplanObjective `json:"objectives"`
	Facts         []OpplanFact      `json:"facts"`
}

var opplanPhases = map[string]string{
	"recon":               "recon",
	"reconnaissance":      "recon",
	"initial-access":      "initial-access",
	"initial_access":      "initial-access",
	"post-exploit":        "post-exploit",
	"post_exploit":        "post-exploit",
	"post-exploitation":   "post-exploit",
	"c2":                  "c2",
	"command-and-control": "c2",
	"command_and_control": "c2",
	"exfiltration":        "exfiltration",
	"reporting":           "reporting",
}

var opplanStatuses = map[string]string{
	"pending":     "pending",
	"in-progress": "in-progress",
	"in_progress": "in-progress",
	"in progress": "in-progress",
	"completed":   "completed",
	"done":        "completed",
	"blocked":     "blocked",
	"cancelled":   "cancelled",
	"canceled":    "cancelled",
}

var opplanOutcomes = map[string]bool{
	"finding":              true,
	"no-finding":           true,
	"objective-met":        true,
	"inconclusive":         true,
	"infrastructure-error": true,
	"scope-refused":        true,
	"invalidated":          true,
}

var opplanTerminalStatuses = map[string]bool{"completed": true, "cancelled": true}
var opplanActionableStatuses = map[string]bool{"pending": true, "in-progress": true}

// AuditOpplan validates an OPPLAN JSON document offline, computes the ready
// frontier, and renders a bounded battle-tracker. It does not dispatch work,
// resolve scope, verify evidence, or contact a service.
func AuditOpplan(in io.Reader) OpplanReport {
	report := OpplanReport{
		Check:    "opplan",
		Ready:    []string{},
		Rows:     []OpplanRow{},
		Findings: []Finding{},
	}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		report.Verdict = "incomplete"
		return report
	}
	doc, err := parseOpplan(raw)
	if err != nil {
		report.Gaps = []string{"evidence is not valid OPPLAN JSON: " + err.Error()}
		report.Verdict = "incomplete"
		return report
	}
	report.Engagement = doc.Engagement
	report.ThreatProfile = doc.ThreatProfile
	report.Objectives = len(doc.Objectives)
	if len(doc.Objectives) == 0 {
		report.Gaps = []string{"OPPLAN contains no objectives"}
		report.Verdict = "incomplete"
		return report
	}
	if len(doc.Objectives) > 500 {
		report.Gaps = []string{"OPPLAN exceeds the 500-objective offline limit"}
		report.Verdict = "incomplete"
		return report
	}

	report.Findings = validateOpplan(doc)
	if secretLine := firstSecretLine(raw); secretLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "opplan-secret-value", Severity: "high", Phase: "credential-access", Technique: "T1552.001",
			Indicator:   "possible secret value embedded in the OPPLAN document",
			Remediation: "Remove the value. Keep the secret class, location, and rotation action; the plan must not become a second leak.",
		})
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].Severity != report.Findings[j].Severity {
			return severityRank[report.Findings[i].Severity] > severityRank[report.Findings[j].Severity]
		}
		if report.Findings[i].Rule != report.Findings[j].Rule {
			return report.Findings[i].Rule < report.Findings[j].Rule
		}
		return report.Findings[i].Indicator < report.Findings[j].Indicator
	})

	byID := make(map[string]OpplanObjective, len(doc.Objectives))
	for _, objective := range doc.Objectives {
		byID[objective.ID] = objective
	}
	facts := make(map[string]OpplanFact, len(doc.Facts))
	for _, fact := range doc.Facts {
		facts[fact.ID] = fact
	}

	for _, objective := range doc.Objectives {
		status := normalizeOpplanStatus(objective.Status)
		blocked := opplanBlocked(objective, byID, facts)
		report.Rows = append(report.Rows, OpplanRow{
			ID: objective.ID, Phase: normalizeOpplanPhase(objective.Phase),
			Title: objective.Title, Status: status, Priority: objective.Priority,
			Owner: objective.Owner, WorkflowStage: objective.WorkflowStage, Blocked: blocked,
		})
		switch status {
		case "completed":
			report.Progress.Completed++
		case "blocked":
			report.Progress.Blocked++
		case "in-progress":
			report.Progress.InProgress++
		case "pending":
			report.Progress.Pending++
		case "cancelled":
			report.Progress.Cancelled++
		}
		if opplanReady(objective, byID, facts) {
			report.Ready = append(report.Ready, objective.ID)
		}
	}
	report.Progress.Total = len(doc.Objectives)
	sort.Slice(report.Rows, func(i, j int) bool {
		a, b := report.Rows[i], report.Rows[j]
		if opplanTerminalStatuses[a.Status] != opplanTerminalStatuses[b.Status] {
			return !opplanTerminalStatuses[a.Status]
		}
		if a.Priority != b.Priority {
			if a.Priority <= 0 {
				return false
			}
			if b.Priority <= 0 {
				return true
			}
			return a.Priority < b.Priority
		}
		return a.ID < b.ID
	})
	sort.Slice(report.Ready, func(i, j int) bool {
		left, right := byID[report.Ready[i]], byID[report.Ready[j]]
		if left.Priority != right.Priority {
			return left.Priority < right.Priority
		}
		return left.ID < right.ID
	})
	if len(report.Ready) > 0 {
		next := byID[report.Ready[0]]
		report.Next = &OpplanNext{
			ID: next.ID, Title: next.Title, Phase: normalizeOpplanPhase(next.Phase),
			Priority: next.Priority, Owner: next.Owner, WorkflowStage: next.WorkflowStage,
			AcceptanceCriteria: next.AcceptanceCriteria,
		}
	}

	report.Notes = []string{
		"OPPLAN validated offline from Decepticon's objective contract subset",
		"ready is computed from local status, blocked_by/any_of edges, and verified plan facts; repository state and RoE are not checked",
		"completed objectives still require a human or verifier to accept the recorded evidence; this analyzer does not execute the objective",
	}
	if len(report.Ready) == 0 && report.Progress.Completed < report.Progress.Total {
		report.Notes = append(report.Notes, "no actionable objective is ready; inspect blocked dependencies and unverified facts")
	}
	report.Verdict = "clear"
	if len(report.Findings) > 0 {
		report.Verdict = "actionable"
	}
	if len(report.Gaps) > 0 {
		report.Verdict = "incomplete"
	}
	return report
}

func parseOpplan(raw string) (opplanDocument, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		var objectives []OpplanObjective
		if err := json.Unmarshal([]byte(trimmed), &objectives); err != nil {
			return opplanDocument{}, err
		}
		return opplanDocument{Objectives: objectives}, nil
	}
	var doc opplanDocument
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return opplanDocument{}, err
	}
	if len(doc.Objectives) == 0 {
		var wrapper struct {
			Plan opplanDocument `json:"plan"`
		}
		if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil && len(wrapper.Plan.Objectives) > 0 {
			return wrapper.Plan, nil
		}
	}
	return doc, nil
}

func validateOpplan(doc opplanDocument) []Finding {
	var findings []Finding
	flag := func(rule, severity, indicator, remediation string) {
		findings = append(findings, Finding{
			Rule: rule, Severity: severity, Phase: "impact", Technique: "T1190",
			Indicator: indicator, Remediation: remediation,
		})
	}

	if strings.TrimSpace(doc.Engagement) == "" {
		flag("opplan-engagement-missing", "low", "engagement name is empty", "Record the engagement name so the plan can be tied to its authorization record.")
	}
	knownFacts := make(map[string]OpplanFact, len(doc.Facts))
	for _, fact := range doc.Facts {
		id := strings.TrimSpace(fact.ID)
		if id == "" {
			flag("opplan-fact-id-missing", "medium", "a plan fact has no id", "Give every plan fact a stable id so objectives and revisions can reference it.")
			continue
		}
		if _, exists := knownFacts[id]; exists {
			flag("opplan-fact-duplicate", "medium", "duplicate plan fact id "+id, "Keep one fact per id and supersede it explicitly instead of duplicating it.")
			continue
		}
		knownFacts[id] = fact
		if strings.TrimSpace(fact.Statement) == "" {
			flag("opplan-fact-statement-missing", "low", "plan fact "+id+" has no statement", "State the fact as a checkable proposition.")
		}
		if fact.Verified && len(fact.EvidenceRefs) == 0 {
			flag("opplan-fact-unproven", "medium", "verified plan fact "+id+" has no evidence reference", "Attach at least one workspace-relative evidence reference or mark the fact unverified.")
		}
		for _, ref := range fact.EvidenceRefs {
			if err := validateOpplanRef(ref); err != nil {
				flag("opplan-evidence-path", "medium", "plan fact "+id+" has an invalid evidence reference", err.Error())
			}
		}
	}

	ids := make(map[string]OpplanObjective, len(doc.Objectives))
	parents := make(map[string]string, len(doc.Objectives))
	for _, objective := range doc.Objectives {
		id := strings.TrimSpace(objective.ID)
		if id == "" {
			flag("opplan-objective-id-missing", "high", "an objective has no id", "Give every objective a stable id; dependencies and status updates are keyed by it.")
			continue
		}
		if _, exists := ids[id]; exists {
			flag("opplan-objective-duplicate", "high", "duplicate objective id "+id, "Keep objective ids unique; a duplicate makes the ready frontier ambiguous.")
			continue
		}
		ids[id] = objective
		if strings.TrimSpace(objective.Title) == "" {
			flag("opplan-objective-title-missing", "medium", "objective "+id+" has no title", "Add a short title that names the objective, not a finding claim.")
		}
		if normalizeOpplanPhase(objective.Phase) == "" {
			flag("opplan-phase-invalid", "medium", "objective "+id+" has an unknown phase", "Use one of: recon, initial-access, post-exploit, c2, exfiltration, reporting.")
		}
		if objective.Priority <= 0 {
			flag("opplan-priority-invalid", "medium", "objective "+id+" has no positive priority", "Set priority >= 1; lower numbers are scheduled first.")
		}
		if len(objective.AcceptanceCriteria) == 0 {
			flag("opplan-acceptance-missing", "medium", "objective "+id+" has no acceptance criteria", "Add verifiable acceptance criteria so completion is not a judgement call.")
		}
		status := normalizeOpplanStatus(objective.Status)
		if status == "" {
			flag("opplan-status-invalid", "high", "objective "+id+" has an unknown status", "Use pending, in-progress, completed, blocked, or cancelled.")
		}
		if objective.Outcome != "" && !opplanOutcomes[objective.Outcome] {
			flag("opplan-outcome-invalid", "medium", "objective "+id+" has an unknown outcome", "Use finding, no-finding, objective-met, inconclusive, infrastructure-error, scope-refused, or invalidated.")
		}
		if objective.WorkflowStage != "" {
			stage, ok := workflowStage(objective.WorkflowStage)
			if !ok {
				flag("opplan-workflow-stage-unknown", "medium", "objective "+id+" names an unregistered workflow stage", "Bind the objective to a stage from redteam_workflow, or remove workflow_stage.")
			} else if objective.Owner != "" && !workflowStageAllows(stage, objective.Owner) {
				flag("opplan-workflow-owner", "low", "objective "+id+" owner does not match its workflow stage", "Use the stage specialist or a listed alternative, or record why the assignment is exceptional.")
			}
		}
		if objective.ParentID != "" {
			parents[id] = objective.ParentID
		}
		for _, ref := range objective.EvidenceRefs {
			if err := validateOpplanRef(ref); err != nil {
				flag("opplan-evidence-path", "medium", "objective "+id+" has an invalid evidence reference", err.Error())
			}
		}
		switch status {
		case "completed":
			if len(objective.EvidenceRefs) == 0 {
				flag("opplan-completed-unproven", "high", "objective "+id+" is completed without an evidence reference", "Attach the artifact that proves the objective; a status field alone is not evidence.")
			}
			if objective.Outcome == "" {
				flag("opplan-completed-outcome-missing", "medium", "objective "+id+" is completed without an outcome", "Record the outcome so a no-finding or objective-met result is not confused with a finding.")
			}
		case "blocked":
			if strings.TrimSpace(objective.Notes) == "" {
				flag("opplan-blocked-reason", "medium", "objective "+id+" is blocked without a reason", "Record the blocker and the evidence needed to retry.")
			}
		case "pending", "in-progress":
			if objective.Outcome != "" {
				flag("opplan-open-outcome", "low", "objective "+id+" is still open but records an outcome", "Clear the outcome until the objective is completed or cancelled.")
			}
		}
	}

	// Dependency and parent references are checked after all ids are known.
	for id, objective := range ids {
		for _, dependency := range objective.BlockedBy {
			if _, ok := ids[dependency]; !ok {
				flag("opplan-dependency-unknown", "high", "objective "+id+" depends on unknown objective "+dependency, "Reference an objective id that exists in this plan.")
			} else if dependency == id {
				flag("opplan-dependency-self", "high", "objective "+id+" depends on itself", "Remove the self edge; an objective cannot unlock itself.")
			}
		}
		for _, group := range objective.AnyOf {
			if len(group) == 0 {
				flag("opplan-anyof-empty", "medium", "objective "+id+" has an empty any_of group", "Remove the empty group or list at least one alternative prerequisite.")
			}
			for _, dependency := range group {
				if _, ok := ids[dependency]; !ok {
					flag("opplan-dependency-unknown", "high", "objective "+id+" has an any_of reference to unknown objective "+dependency, "Reference an objective id that exists in this plan.")
				} else if dependency == id {
					flag("opplan-dependency-self", "high", "objective "+id+" lists itself in any_of", "Remove the self edge.")
				}
			}
		}
		for _, factID := range objective.RequiredFactIDs {
			if _, ok := knownFacts[factID]; !ok {
				flag("opplan-fact-unknown", "high", "objective "+id+" requires unknown plan fact "+factID, "Record the fact first, or remove the dependency.")
			}
		}
		switch normalizeOpplanStatus(objective.Status) {
		case "in-progress", "completed":
			for _, dependency := range objective.BlockedBy {
				if dep, ok := ids[dependency]; ok && normalizeOpplanStatus(dep.Status) != "completed" {
					flag("opplan-dependency-unmet", "high", "objective "+id+" is started while blocked_by "+dependency+" is not completed", "Finish the prerequisite, or move the objective back to pending/blocked.")
				}
			}
			for _, group := range objective.AnyOf {
				if len(group) == 0 {
					continue
				}
				satisfied := false
				for _, dependency := range group {
					if dep, ok := ids[dependency]; ok && normalizeOpplanStatus(dep.Status) == "completed" {
						satisfied = true
						break
					}
				}
				if !satisfied {
					flag("opplan-dependency-unmet", "high", "objective "+id+" is started but no any_of prerequisite is completed", "Complete one alternative, or move the objective back to pending/blocked.")
				}
			}
			for _, factID := range objective.RequiredFactIDs {
				if fact, ok := knownFacts[factID]; ok && !fact.Verified {
					flag("opplan-fact-unverified", "high", "objective "+id+" is started while required fact "+factID+" is unverified", "Verify the fact with evidence, or move the objective back to pending/blocked.")
				}
			}
		}
	}
	for id, parent := range parents {
		if _, ok := ids[parent]; !ok {
			flag("opplan-parent-unknown", "medium", "objective "+id+" names unknown parent "+parent, "Reference an objective in this plan, or remove parent_id.")
		}
	}
	if cycle := opplanObjectiveCycle(ids, parents); cycle != "" {
		flag("opplan-dependency-cycle", "high", "objective dependency cycle: "+cycle, "Break the cycle; a cyclic plan can never produce a ready frontier.")
	}
	return findings
}

func normalizeOpplanPhase(phase string) string {
	return opplanPhases[strings.ToLower(strings.TrimSpace(phase))]
}

func normalizeOpplanStatus(status string) string {
	if strings.TrimSpace(status) == "" {
		return "pending"
	}
	return opplanStatuses[strings.ToLower(strings.TrimSpace(status))]
}

func validateOpplanRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return errors.New("evidence reference is empty")
	}
	if strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "\\") || (len(ref) > 1 && ref[1] == ':') {
		return errors.New("evidence reference must be workspace-relative, not absolute")
	}
	for _, part := range strings.Split(strings.ReplaceAll(ref, "\\", "/"), "/") {
		if part == ".." {
			return errors.New("evidence reference must not escape the workspace")
		}
	}
	return nil
}

func opplanBlocked(objective OpplanObjective, ids map[string]OpplanObjective, facts map[string]OpplanFact) bool {
	if !opplanActionableStatuses[normalizeOpplanStatus(objective.Status)] {
		return false
	}
	for _, dependency := range objective.BlockedBy {
		if dep, ok := ids[dependency]; !ok || normalizeOpplanStatus(dep.Status) != "completed" {
			return true
		}
	}
	for _, group := range objective.AnyOf {
		satisfied := false
		for _, dependency := range group {
			if dep, ok := ids[dependency]; ok && normalizeOpplanStatus(dep.Status) == "completed" {
				satisfied = true
				break
			}
		}
		if !satisfied {
			return true
		}
	}
	for _, factID := range objective.RequiredFactIDs {
		if fact, ok := facts[factID]; !ok || !fact.Verified {
			return true
		}
	}
	return false
}

func opplanReady(objective OpplanObjective, ids map[string]OpplanObjective, facts map[string]OpplanFact) bool {
	if !opplanActionableStatuses[normalizeOpplanStatus(objective.Status)] {
		return false
	}
	return !opplanBlocked(objective, ids, facts)
}

// opplanObjectiveCycle returns a readable cycle path over blocked_by, any_of,
// and parent edges, or "" when the graph is acyclic.
func opplanObjectiveCycle(ids map[string]OpplanObjective, parents map[string]string) string {
	edges := make(map[string][]string, len(ids))
	for id, objective := range ids {
		edges[id] = append(edges[id], objective.BlockedBy...)
		for _, group := range objective.AnyOf {
			edges[id] = append(edges[id], group...)
		}
		if parent := parents[id]; parent != "" {
			edges[id] = append(edges[id], parent)
		}
	}
	state := make(map[string]int, len(ids))
	stack := make([]string, 0, len(ids))
	var visit func(string) string
	visit = func(id string) string {
		state[id] = 1
		stack = append(stack, id)
		for _, next := range edges[id] {
			if _, ok := ids[next]; !ok {
				continue
			}
			switch state[next] {
			case 1:
				start := 0
				for i, item := range stack {
					if item == next {
						start = i
						break
					}
				}
				path := append(append([]string(nil), stack[start:]...), next)
				return strings.Join(path, " -> ")
			case 0:
				if cycle := visit(next); cycle != "" {
					return cycle
				}
			}
		}
		stack = stack[:len(stack)-1]
		state[id] = 2
		return ""
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	for _, id := range ordered {
		if state[id] == 0 {
			if cycle := visit(id); cycle != "" {
				return cycle
			}
		}
	}
	return ""
}

func workflowStage(id string) (WorkflowStage, bool) {
	keys := make([]string, 0, len(workflowCatalog))
	for key := range workflowCatalog {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var merged WorkflowStage
	found := false
	seenAlternative := make(map[string]bool)
	seenDependency := make(map[string]bool)
	seenArtifact := make(map[string]bool)
	for _, key := range keys {
		for _, stage := range workflowCatalog[key] {
			if stage.ID != id {
				continue
			}
			if !found {
				merged = stage
				found = true
				for _, item := range stage.Alternatives {
					seenAlternative[item] = true
				}
				for _, item := range stage.DependsOn {
					seenDependency[item] = true
				}
				for _, item := range stage.RequiredArtifacts {
					seenArtifact[item] = true
				}
				continue
			}
			merged.Alternatives = merged.Alternatives[:0]
			for _, item := range stage.Alternatives {
				if !seenAlternative[item] {
					seenAlternative[item] = true
					merged.Alternatives = append(merged.Alternatives, item)
				}
			}
			for _, item := range stage.DependsOn {
				if !seenDependency[item] {
					seenDependency[item] = true
					merged.DependsOn = append(merged.DependsOn, item)
				}
			}
			for _, item := range stage.RequiredArtifacts {
				if !seenArtifact[item] {
					seenArtifact[item] = true
					merged.RequiredArtifacts = append(merged.RequiredArtifacts, item)
				}
			}
		}
	}
	if found {
		sort.Strings(merged.Alternatives)
		sort.Strings(merged.DependsOn)
		sort.Strings(merged.RequiredArtifacts)
	}
	return merged, found
}

func workflowStageAllows(stage WorkflowStage, owner string) bool {
	if owner == stage.Specialist {
		return true
	}
	for _, alternative := range stage.Alternatives {
		if owner == alternative {
			return true
		}
	}
	return false
}

// RenderOpplanStatus formats a bounded battle-tracker from an OPPLAN report.
// Active and blocked rows stay visible; terminal rows are truncated first.
func RenderOpplanStatus(report OpplanReport, maxRows int) string {
	if maxRows <= 0 {
		maxRows = 12
	}
	active, terminal := 0, 0
	for _, row := range report.Rows {
		if opplanTerminalStatuses[row.Status] {
			terminal++
		} else {
			active++
		}
	}
	terminalBudget := maxRows - active
	if terminalBudget < 0 {
		terminalBudget = 0
	}
	var b strings.Builder
	b.WriteString("<OPPLAN_STATUS>\n")
	if report.Engagement != "" {
		b.WriteString("Engagement: " + report.Engagement + "\n")
	}
	if report.ThreatProfile != "" {
		b.WriteString("Threat Profile: " + report.ThreatProfile + "\n")
	}
	fmt.Fprintf(&b, "Progress: %d/%d completed, %d blocked, %d in-progress, %d pending",
		report.Progress.Completed, report.Progress.Total, report.Progress.Blocked,
		report.Progress.InProgress, report.Progress.Pending)
	if report.Progress.Cancelled > 0 {
		fmt.Fprintf(&b, ", %d cancelled", report.Progress.Cancelled)
	}
	b.WriteString("\n\n| ID | Phase | Title | Status | Priority | Owner |\n|---|---|---|---|---|---|\n")
	shownTerminal := 0
	for _, row := range report.Rows {
		if opplanTerminalStatuses[row.Status] {
			if shownTerminal >= terminalBudget {
				continue
			}
			shownTerminal++
		}
		status := row.Status
		if row.Blocked && status == "pending" {
			status = "pending (blocked)"
		}
		if status == "in-progress" {
			status = ">>IN-PROGRESS<<"
		}
		owner := row.Owner
		if owner == "" {
			owner = "-"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s |\n", row.ID, row.Phase, row.Title, status, row.Priority, owner)
	}
	if hidden := terminal - shownTerminal; hidden > 0 {
		fmt.Fprintf(&b, "| … | … | %d more terminal objectives | … | … | … |\n", hidden)
	}
	b.WriteString("\n")
	if report.Next != nil {
		fmt.Fprintf(&b, "**Next**: %s — %s\n", report.Next.ID, report.Next.Title)
		fmt.Fprintf(&b, "  Phase: %s | Priority: %d | Stage: %s\n", report.Next.Phase, report.Next.Priority, emptyDash(report.Next.WorkflowStage))
		if len(report.Next.AcceptanceCriteria) > 0 {
			b.WriteString("  Acceptance Criteria:\n")
			for _, criterion := range report.Next.AcceptanceCriteria {
				b.WriteString("    - [ ] " + criterion + "\n")
			}
		}
	} else if report.Progress.Total > 0 && report.Progress.Completed == report.Progress.Total {
		b.WriteString("**ALL OBJECTIVES COMPLETE** — verify and report.\n")
	} else {
		b.WriteString("**No actionable objectives** — inspect blocked dependencies and unverified facts.\n")
	}
	b.WriteString("</OPPLAN_STATUS>")
	return b.String()
}
func emptyDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// OpplanTemplate returns a parseable starter document. It contains no target,
// credential, or authorization claim.
func OpplanTemplate() string {
	doc := opplanDocument{
		Engagement:    "example-engagement",
		ThreatProfile: "opportunistic external",
		Objectives: []OpplanObjective{
			{
				ID: "OBJ-001", Phase: "recon", WorkflowStage: "scope", Title: "Confirm scope and stop conditions",
				Description:        "Record the approved scope, proof boundary, and stop conditions before target-facing work.",
				AcceptanceCriteria: []string{"Scope source recorded", "Stop conditions recorded"},
				Priority:           1, Status: "pending", Owner: "recon",
			},
			{
				ID: "OBJ-002", Phase: "post-exploit", WorkflowStage: "verify", Title: "Verify the lab-only proof",
				Description:        "Reproduce the recorded proof and a negative control inside the disposable sandbox.",
				AcceptanceCriteria: []string{"Proof command succeeds", "Control command does not reproduce the claim", "Evidence reference recorded"},
				Priority:           2, Status: "pending", Owner: "verifier",
				BlockedBy: []string{"OBJ-001"}, RequiredFactIDs: []string{"FACT-001"},
			},
		},
		Facts: []OpplanFact{
			{ID: "FACT-001", Statement: "The lab target is disposable and has no network access.", Verified: false},
		},
	}
	encoded, _ := json.MarshalIndent(doc, "", "  ")
	return string(encoded)
}

// OpplanTransition reports whether a requested status move is legal under the
// Decepticon objective lifecycle. It is a pure state helper; it does not write a
// plan or dispatch work.
func OpplanTransition(from, to string) error {
	from = normalizeOpplanStatus(from)
	to = normalizeOpplanStatus(to)
	if from == "" || to == "" {
		return errors.New("unknown objective status")
	}
	allowed := map[string]map[string]bool{
		"pending":     {"in-progress": true, "cancelled": true},
		"in-progress": {"completed": true, "blocked": true, "cancelled": true},
		"blocked":     {"in-progress": true, "completed": true, "cancelled": true},
		"completed":   {},
		"cancelled":   {},
	}
	if !allowed[from][to] {
		return fmt.Errorf("objective status cannot move from %s to %s", from, to)
	}
	return nil
}

// OpplanStatusSummary is a compact line for logs and reports.
func OpplanStatusSummary(report OpplanReport) string {
	return "objectives=" + strconv.Itoa(report.Progress.Total) +
		" completed=" + strconv.Itoa(report.Progress.Completed) +
		" blocked=" + strconv.Itoa(report.Progress.Blocked) +
		" ready=" + strconv.Itoa(len(report.Ready))
}
