package redteam

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mevarx/Skinner/internal/tools"
)

const maxHandoffTasks = 16

// HandoffRequest is one role-bound task for BuildHandoff.
type HandoffRequest struct {
	Role         string   `json:"role"`
	Task         string   `json:"task"`
	ObjectiveID  string   `json:"objective_id,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

// HandoffTask is one resolved, read-only delegation. It combines the caller's
// task with the role's handoff contract (inputs, outputs, acceptance criteria,
// bound tools, next role) and machine-checkable result schema.
type HandoffTask struct {
	Role         string          `json:"role"`
	Mode         string          `json:"mode"`
	ObjectiveID  string          `json:"objective_id,omitempty"`
	Task         string          `json:"task"`
	EvidenceRefs []string        `json:"evidence_refs,omitempty"`
	Tools        []string        `json:"tools,omitempty"`
	Inputs       []string        `json:"inputs,omitempty"`
	Outputs      []string        `json:"outputs,omitempty"`
	Acceptance   []string        `json:"acceptance,omitempty"`
	Handoff      string          `json:"handoff,omitempty"`
	ResultSchema json.RawMessage `json:"result_schema,omitempty"`
}

// HandoffPlan is the deterministic output of BuildHandoff. It is planning
// metadata only: no worker is dispatched and no target is contacted.
type HandoffPlan struct {
	Check                   string         `json:"check"`
	Verdict                 string         `json:"verdict"`
	Tasks                   []HandoffTask  `json:"tasks"`
	DelegateParallelPayload map[string]any `json:"delegate_parallel_payload,omitempty"`
	DelegateSubagentPayload map[string]any `json:"delegate_subagent_payload,omitempty"`
	Findings                []Finding      `json:"findings"`
	Gaps                    []string       `json:"gaps,omitempty"`
	Notes                   []string       `json:"notes,omitempty"`
}

// BuildHandoff resolves explicit role-bound tasks against the red-team roster
// and builds paste-ready delegate_subagent/delegate_parallel payloads. Every
// task is forced read-only, evidence references must stay workspace-relative,
// and unknown roles or missing tasks make the plan incomplete.
func BuildHandoff(requests []HandoffRequest) HandoffPlan {
	plan := HandoffPlan{
		Check:    "handoff",
		Tasks:    []HandoffTask{},
		Findings: []Finding{},
		Notes: []string{
			"handoff plans are planning metadata only; no worker was dispatched and no target was contacted",
			"every red-team handoff is read_only and resolves to the role's persona and bound analyzers",
		},
	}
	if len(requests) == 0 {
		plan.Gaps = []string{"at least one role-bound task is required"}
		plan.Verdict = "incomplete"
		return plan
	}
	if len(requests) > maxHandoffTasks {
		plan.Gaps = []string{fmt.Sprintf("too many handoff tasks: %d requested, limit is %d", len(requests), maxHandoffTasks)}
		plan.Verdict = "incomplete"
		return plan
	}

	for i, req := range requests {
		role := strings.ToLower(strings.TrimSpace(req.Role))
		task := strings.TrimSpace(req.Task)
		if role == "" {
			plan.Gaps = append(plan.Gaps, fmt.Sprintf("task %d has no role", i+1))
			continue
		}
		agent, ok := Lookup(role)
		if !ok {
			plan.Gaps = append(plan.Gaps, fmt.Sprintf("task %d names unknown red-team role %q: choose one of %s", i+1, role, AgentNames()))
			continue
		}
		if task == "" {
			plan.Gaps = append(plan.Gaps, fmt.Sprintf("task %d (%s) has no task text", i+1, agent.Name))
			continue
		}
		refs, refErr := normalizeHandoffRefs(req.EvidenceRefs)
		if refErr != nil {
			plan.Gaps = append(plan.Gaps, fmt.Sprintf("task %d (%s): %s", i+1, agent.Name, refErr.Error()))
			continue
		}
		plan.Tasks = append(plan.Tasks, HandoffTask{
			Role:         agent.Name,
			Mode:         "read_only",
			ObjectiveID:  strings.TrimSpace(req.ObjectiveID),
			Task:         composeHandoffTask(agent, task, refs),
			EvidenceRefs: refs,
			Tools:        append([]string(nil), agent.Tools...),
			Inputs:       append([]string(nil), agent.Inputs...),
			Outputs:      append([]string(nil), agent.Outputs...),
			Acceptance:   append([]string(nil), agent.Acceptance...),
			Handoff:      agent.Handoff,
			ResultSchema: ResultSchemaFor(agent.Name),
		})
	}

	if len(plan.Gaps) > 0 {
		plan.Verdict = "incomplete"
		return plan
	}

	entries := make([]map[string]any, 0, len(plan.Tasks))
	for _, task := range plan.Tasks {
		entries = append(entries, delegateEntry(task.Role, task.Task, task.ResultSchema))
	}
	plan.DelegateParallelPayload = map[string]any{"tasks": entries}
	if len(entries) == 1 {
		plan.DelegateSubagentPayload = entries[0]
	}
	plan.Verdict = "actionable"
	return plan
}

func normalizeHandoffRefs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	refs := make([]string, 0, len(raw))
	for _, ref := range raw {
		ref = strings.TrimSpace(ref)
		if err := validateOpplanRef(ref); err != nil {
			return nil, fmt.Errorf("invalid evidence reference %q: %w", ref, err)
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

func composeHandoffTask(agent Agent, task string, refs []string) string {
	var b strings.Builder
	b.WriteString(task)
	b.WriteString(" Work offline and read-only; never contact live targets, execute exploits, replay credentials, or reproduce secret values.")
	if len(refs) > 0 {
		b.WriteString(" Evidence references (workspace-relative): ")
		b.WriteString(strings.Join(refs, ", "))
		b.WriteString(".")
	}
	if len(agent.Acceptance) > 0 {
		b.WriteString(" Acceptance criteria: ")
		b.WriteString(strings.Join(agent.Acceptance, "; "))
		b.WriteString(".")
	}
	if agent.Name == "scribe" {
		b.WriteString(" Return the final Markdown report in your role format.")
	} else {
		b.WriteString(" Return only the JSON object your role contract requires; put anything unproven in gaps.")
	}
	return b.String()
}

// delegateEntry builds one delegate_subagent/delegate_parallel task entry. A
// role with a JSON result contract carries result_schema so the orchestrator
// receives a parsed, validated report.
func delegateEntry(role, task string, schema json.RawMessage) map[string]any {
	entry := map[string]any{"role": role, "task": task, "mode": "read_only"}
	if len(schema) > 0 {
		entry["result_schema"] = schema
	}
	return entry
}

// buildHandoffPlan applies the tool-level mode guard to BuildHandoff. The
// native tool and the MCP handler share it so both reject non-read-only modes
// before populating any delegation payload.
func buildHandoffPlan(requests []HandoffRequest, mode string) HandoffPlan {
	if mode = strings.TrimSpace(mode); mode != "" && !strings.EqualFold(mode, "read_only") {
		return HandoffPlan{
			Check:    "handoff",
			Verdict:  "incomplete",
			Tasks:    []HandoffTask{},
			Findings: []Finding{},
			Gaps:     []string{fmt.Sprintf("red-team handoffs are read-only; mode %q is not supported", mode)},
			Notes: []string{
				"handoff plans are planning metadata only; no worker was dispatched and no target was contacted",
				"every red-team handoff is read_only and resolves to the role's persona and bound analyzers",
			},
		}
	}
	return BuildHandoff(requests)
}

// HandoffTool builds role-bound delegation payloads for ad-hoc tasks without an
// OPPLAN. It is read-only planning metadata and never dispatches a worker.
type HandoffTool struct{}

// Spec implements tools.Tool.
func (t *HandoffTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "redteam_handoff",
		Description: "Build offline role-bound delegate_subagent/delegate_parallel payloads for one or more red-team roles, including each role's inputs, outputs, acceptance criteria, handoff target, bound tools, and JSON result schema. Read-only; never dispatches workers or contacts targets.",
		Parameters: json.RawMessage(`{
			"type": "object",
			"properties": {
				"tasks": {
					"type": "array",
					"minItems": 1,
					"maxItems": 16,
					"description": "Role-bound tasks to package for delegation.",
					"items": {
						"type": "object",
						"properties": {
							"role": {"type": "string", "description": "Roster role name, for example recon, surface, verifier, or scribe."},
							"task": {"type": "string", "description": "Scoped task instructions for the worker."},
							"objective_id": {"type": "string", "description": "Optional OPPLAN objective id."},
							"evidence_refs": {"type": "array", "items": {"type": "string"}, "description": "Optional workspace-relative evidence paths."}
						},
						"required": ["role", "task"]
					}
				},
				"mode": {"type": "string", "enum": ["read_only"], "description": "Red-team handoffs are always read_only."}
			},
			"required": ["tasks"]
		}`),
	}
}

// RequiresApproval implements tools.Tool.
func (t *HandoffTool) RequiresApproval() bool { return false }

// ReadOnly implements the harness read-only marker so read-only root sessions
// can call the handoff builder. Delegated workers do not receive it.
func (t *HandoffTool) ReadOnly() bool { return true }

// Execute implements tools.Tool.
func (t *HandoffTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	var in struct {
		Tasks []HandoffRequest `json:"tasks"`
		Mode  string           `json:"mode"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return tools.Result{}, fmt.Errorf("invalid redteam_handoff arguments: %w", err)
		}
	}
	plan := buildHandoffPlan(in.Tasks, in.Mode)
	encoded, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return tools.Result{}, err
	}
	result := tools.Result{Executed: true, Output: string(encoded), Data: encoded}
	if plan.Verdict == "incomplete" {
		result.Error = "handoff plan incomplete; fix the gaps and retry"
	}
	return result, nil
}
