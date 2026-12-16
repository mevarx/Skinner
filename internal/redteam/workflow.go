package redteam

import (
	"io"
	"sort"
	"strings"
)

// WorkflowStage is one deterministic engagement stage derived from Decepticon's
// workflow catalog (red-team/bug-bounty/pentest). It is planning metadata only:
// it does not authorize targets, techniques, or data access.
type WorkflowStage struct {
	ID                string   `json:"id"`
	Specialist        string   `json:"specialist"`
	Alternatives      []string `json:"alternatives,omitempty"`
	DependsOn         []string `json:"depends_on,omitempty"`
	RequiredArtifacts []string `json:"required_artifacts,omitempty"`
	Purpose           string   `json:"purpose"`
}

// WorkflowPlan is the structured output of the workflow analyzer.
type WorkflowPlan struct {
	Check    string          `json:"check"`
	Verdict  string          `json:"verdict"`
	Kind     string          `json:"kind"`
	Reviewed int             `json:"reviewed"`
	Stages   []WorkflowStage `json:"stages"`
	Findings []Finding       `json:"findings"`
	Gaps     []string        `json:"gaps,omitempty"`
	Notes    []string        `json:"notes,omitempty"`
}

var workflowCatalog = map[string][]WorkflowStage{
	"red-team": {
		{ID: "scope", Specialist: "recon", DependsOn: []string{}, RequiredArtifacts: []string{"plan/mission.md"}, Purpose: "Bind scope, mission objective, stop conditions, and authorized evidence sources."},
		{ID: "discover", Specialist: "recon", Alternatives: []string{"surface", "detection", "phishing", "kit", "arsenal", "creds"}, DependsOn: []string{"scope"}, RequiredArtifacts: []string{"recon/SUMMARY.md"}, Purpose: "Collect missing surface/prerequisite evidence only when existing artifacts do not already establish it."},
		{ID: "prove", Specialist: "exploit", Alternatives: []string{"opsec", "detection"}, DependsOn: []string{"scope"}, RequiredArtifacts: []string{"findings/info_observations-and-negative-results.md", "findings/objective-results.md"}, Purpose: "Produce bounded proof or an explicit negative/blocker; keep raw positive and negative-control evidence."},
		{ID: "verify", Specialist: "verifier", DependsOn: []string{"prove"}, RequiredArtifacts: []string{"plan/artifact-registry.json"}, Purpose: "Independently reproduce the claim with a control; record verified, false_positive, or unverified without rewriting evidence."},
		{ID: "report", Specialist: "scribe", DependsOn: []string{"verify"}, RequiredArtifacts: []string{"report/security-assessment-report.md"}, Purpose: "Synthesize confirmed evidence, limitations, and defender handoff; do not promote unverified claims."},
	},
	"bug-bounty": {
		{ID: "scope", Specialist: "recon", DependsOn: []string{}, RequiredArtifacts: []string{"plan/program-scope.md"}, Purpose: "Record program assets, exclusions, disclosure constraints, and proof boundaries from authoritative brief."},
		{ID: "discover", Specialist: "recon", Alternatives: []string{"surface", "arsenal", "creds"}, DependsOn: []string{"scope"}, RequiredArtifacts: []string{"recon/SUMMARY.md"}, Purpose: "Inventory in-scope surface; preserve omissions and rate-limit blockers."},
		{ID: "validate", Specialist: "exploit", Alternatives: []string{"detection"}, DependsOn: []string{"scope"}, RequiredArtifacts: []string{"findings/info_observations-and-negative-results.md"}, Purpose: "Validate candidate mechanism with minimal proof and negative control; stop at program proof/data boundary."},
		{ID: "verify", Specialist: "verifier", DependsOn: []string{"validate"}, RequiredArtifacts: []string{"plan/artifact-registry.json"}, Purpose: "Apply seven-question gate: scope, impact, PoC, severity floor, reproducibility, duplicate evidence, title quality."},
		{ID: "report", Specialist: "scribe", DependsOn: []string{"verify"}, RequiredArtifacts: []string{"report/security-assessment-report.md"}, Purpose: "Prepare reviewable report with evidence, CVSS vector, eligibility caveats, and redacted secrets; no external submission."},
	},
	"pentest": {
		{ID: "scope", Specialist: "recon", DependsOn: []string{}, RequiredArtifacts: []string{"plan/coverage-matrix.md"}, Purpose: "Build coverage matrix from authorized assets, roles, and security controls."},
		{ID: "discover", Specialist: "recon", Alternatives: []string{"surface", "arsenal", "creds", "opsec"}, DependsOn: []string{"scope"}, RequiredArtifacts: []string{"recon/SUMMARY.md"}, Purpose: "Inventory agreed surfaces and authentication roles; record untested/blocked entries explicitly."},
		{ID: "assess", Specialist: "exploit", Alternatives: []string{"detection", "phishing"}, DependsOn: []string{"scope"}, RequiredArtifacts: []string{"findings/info_observations-and-negative-results.md"}, Purpose: "Test controls with least-intrusive adequate proof and controls; keep findings linked to coverage matrix."},
		{ID: "verify", Specialist: "verifier", DependsOn: []string{"assess"}, RequiredArtifacts: []string{"plan/artifact-registry.json"}, Purpose: "Independently reproduce with a control; preserve unverified/blocked status when evidence is insufficient."},
		{ID: "report", Specialist: "scribe", DependsOn: []string{"verify"}, RequiredArtifacts: []string{"report/security-assessment-report.md"}, Purpose: "Reconcile residual risks, remediation priorities, retest criteria, and explicit coverage limitations."},
	},
}

// AuditWorkflow auto-detects the engagement kind from the supplied objective.
func AuditWorkflow(in io.Reader) WorkflowPlan {
	return AuditWorkflowKind(in, "")
}

// AuditWorkflowKind emits a deterministic staged engagement plan derived from
// Decepticon's workflow catalog. An explicit kind (red-team, bug-bounty,
// pentest) overrides detection; an unknown explicit kind is incomplete rather
// than silently falling back. It is offline planning metadata only; it does not
// authorize targets, techniques, data access, persistence, or submission.
func AuditWorkflowKind(in io.Reader, kind string) WorkflowPlan {
	plan := WorkflowPlan{Check: "workflow", Kind: "red-team", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		plan.Gaps = []string{err.Error()}
		plan.Verdict = "incomplete"
		return plan
	}
	lower := strings.ToLower(raw)
	plan.Reviewed = numberLines(raw)

	requested := normalizeWorkflowKind(kind)
	if strings.TrimSpace(kind) != "" && requested == "" {
		plan.Kind = "unknown"
		plan.Gaps = []string{`unknown workflow kind "` + strings.TrimSpace(kind) + `": choose red-team, bug-bounty, or pentest`}
		plan.Verdict = "incomplete"
		return plan
	}
	plan.Kind = requested
	if plan.Kind == "" {
		plan.Kind = detectWorkflowKind(lower)
	}
	stages := workflowCatalog[plan.Kind]
	plan.Stages = make([]WorkflowStage, len(stages))
	copy(plan.Stages, stages)

	// Deterministic guardrail findings based on missing evidence markers.
	if !containsAny(lower, []string{"scope", "roe", "rules of engagement", "authorized", "program brief", "in-scope", "asset"}) {
		plan.Findings = append(plan.Findings, Finding{
			Rule: "workflow-missing-scope", Severity: "high", Phase: "reconnaissance", Technique: "T1595",
			Indicator:   "no scope/authorization marker found in objective",
			Remediation: "Record approved scope (RoE/program brief/assets/exclusions) before any target-facing work. Missing scope blocks execution; it does not authorize guessing.",
		})
	}
	if !containsAny(lower, []string{"stop", "budget", "deadline", "exit", "done when", "success criteria"}) {
		plan.Findings = append(plan.Findings, Finding{
			Rule: "workflow-missing-stop-condition", Severity: "medium", Phase: "impact", Technique: "T1190",
			Indicator:   "no stop condition or budget marker found",
			Remediation: "Define stop conditions, budget, and proof boundary so validation does not drift past authorized impact.",
		})
	}
	if containsAny(lower, []string{"credential", "password", "token", "secret", "cookie", "session"}) {
		plan.Findings = append(plan.Findings, Finding{
			Rule: "workflow-secret-handling", Severity: "medium", Phase: "credential-access", Technique: "T1552.001",
			Indicator:   "objective mentions credential material",
			Remediation: "Handle captured secrets as burned: name class/location only, never reproduce values in logs or reports, and record rotation/containment steps.",
		})
	}
	if containsAny(lower, []string{"prod", "production", "live", "external", "customer"}) {
		plan.Findings = append(plan.Findings, Finding{
			Rule: "workflow-live-target-risk", Severity: "high", Phase: "impact", Technique: "T1190",
			Indicator:   "objective references a live/production context",
			Remediation: "Confirm explicit authorization and proof boundary before action. Prefer isolated lab validation; do not contact or exploit live targets from this offline workflow.",
		})
	}

	sort.Slice(plan.Findings, func(i, j int) bool {
		if plan.Findings[i].Severity != plan.Findings[j].Severity {
			return severityRank[plan.Findings[i].Severity] > severityRank[plan.Findings[j].Severity]
		}
		return plan.Findings[i].Rule < plan.Findings[j].Rule
	})
	plan.Notes = []string{
		"workflow stages derived from Decepticon workflow catalog (offline planning metadata only)",
		"stages select work; they do not authorize targets, techniques, data access, persistence, or external submission",
		"required artifacts are acceptance requirements, not proof of completion; adapt the paths to the workspace",
		"discovery is optional when existing evidence already establishes the needed surface/prerequisites",
		"run redteam_gate on each candidate finding before the verify and report stages",
	}
	switch {
	case len(plan.Gaps) > 0:
		plan.Verdict = "incomplete"
	case len(plan.Findings) > 0:
		plan.Verdict = "actionable"
	default:
		plan.Verdict = "clear"
	}
	return plan
}

func normalizeWorkflowKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "auto":
		return ""
	case "red-team", "redteam", "red team", "offensive":
		return "red-team"
	case "bug-bounty", "bugbounty", "bug bounty", "bounty":
		return "bug-bounty"
	case "pentest", "pen-test", "penetration-test", "penetration test":
		return "pentest"
	default:
		return ""
	}
}

func detectWorkflowKind(lower string) string {
	switch {
	case containsAny(lower, []string{"bug bounty", "bug-bounty", "bounty", "hackerone", "bugcrowd", "intigriti", "immunefi", "submission"}):
		return "bug-bounty"
	case containsAny(lower, []string{"pentest", "pen-test", "penetration test", "coverage matrix", "security assessment", "retest"}):
		return "pentest"
	default:
		return "red-team"
	}
}
