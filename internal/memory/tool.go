package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mevarx/Skinner/internal/tools"
)

// RecallTool retrieves relevant memories for the current workspace and global scope.
type RecallTool struct {
	Store         *Store
	WorkspaceRoot string
}

type recallArgs struct {
	Query string `json:"query"`
	Kind  string `json:"kind"`
	Scope string `json:"scope"`
	Limit int    `json:"limit"`
}

func (t *RecallTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "memory_recall",
		Description: "Recall persisted workspace and global memories (facts, preferences, lessons, playbooks, findings) ranked by relevance, quality, and recency.",
		Parameters: json.RawMessage(`{
			"type": "object",
			"properties": {
				"query": {
					"type": "string",
					"description": "Search query to rank memories against; leave empty to fetch top active memories"
				},
				"kind": {
					"type": "string",
					"enum": ["fact", "preference", "lesson", "playbook", "finding"],
					"description": "Optional memory kind filter"
				},
				"scope": {
					"type": "string",
					"enum": ["all", "workspace", "global"],
					"description": "Scope to search (default all)"
				},
				"limit": {
					"type": "integer",
					"description": "Maximum number of memories to return (1-30, default 6)"
				}
			}
		}`),
	}
}

func (*RecallTool) RequiresApproval() bool { return false }

func (*RecallTool) ReadOnly() bool { return true }

func (t *RecallTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	if t.Store == nil {
		return tools.Result{Error: "memory store is not configured"}, nil
	}
	var a recallArgs
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return tools.Result{Error: fmt.Sprintf("invalid arguments: %v", err)}, nil
		}
	}
	var kinds []string
	if strings.TrimSpace(a.Kind) != "" {
		kinds = []string{strings.TrimSpace(a.Kind)}
	}
	memories, err := t.Store.Recall(RecallOptions{
		Workspace: t.WorkspaceRoot,
		Query:     a.Query,
		Scope:     a.Scope,
		Kinds:     kinds,
		Limit:     a.Limit,
	})
	if err != nil {
		return tools.Result{Error: err.Error()}, nil
	}
	if memories == nil {
		memories = []Record{}
	}
	payload := struct {
		Memories []Record `json:"memories"`
		Count    int      `json:"count"`
	}{
		Memories: memories,
		Count:    len(memories),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return tools.Result{}, err
	}
	return tools.Result{Output: string(b), Data: b}, nil
}

// SaveTool saves, archives, or records feedback on persistent memories.
type SaveTool struct {
	Store         *Store
	WorkspaceRoot string
	SessionID     func() string
}

type saveArgs struct {
	Action     string   `json:"action"`
	ID         string   `json:"id"`
	Helpful    *bool    `json:"helpful"`
	Scope      string   `json:"scope"`
	Kind       string   `json:"kind"`
	Title      string   `json:"title"`
	Content    string   `json:"content"`
	Tags       []string `json:"tags"`
	Confidence float64  `json:"confidence"`
}

func (t *SaveTool) Spec() tools.ToolSpec {
	return tools.ToolSpec{
		Name:        "memory_save",
		Description: "Persist, reinforce, or archive reusable memories (facts, preferences, lessons, playbooks, findings). Secrets are redacted automatically.",
		Parameters: json.RawMessage(`{
			"type": "object",
			"properties": {
				"action": {
					"type": "string",
					"enum": ["save", "forget", "feedback"],
					"description": "Operation to perform (default save)"
				},
				"id": {
					"type": "string",
					"description": "Memory ID (required for forget and feedback)"
				},
				"helpful": {
					"type": "boolean",
					"description": "Whether the recalled memory helped (required for feedback)"
				},
				"scope": {
					"type": "string",
					"enum": ["workspace", "global"],
					"description": "Memory scope (default workspace when workspace is known)"
				},
				"kind": {
					"type": "string",
					"enum": ["fact", "preference", "lesson", "playbook", "finding"],
					"description": "Memory category (default fact)"
				},
				"title": {
					"type": "string",
					"description": "Concise memory title (max 200 bytes)"
				},
				"content": {
					"type": "string",
					"description": "Actionable memory body (max 2048 bytes)"
				},
				"tags": {
					"type": "array",
					"items": {"type": "string"},
					"description": "Short lowercase keywords for recall"
				},
				"confidence": {
					"type": "number",
					"description": "Confidence in [0.05, 1.0] (default 0.70)"
				}
			}
		}`),
	}
}

func (*SaveTool) RequiresApproval() bool { return false }

func (*SaveTool) ReadOnly() bool { return false }

func (t *SaveTool) Execute(_ context.Context, args json.RawMessage) (tools.Result, error) {
	if t.Store == nil {
		return tools.Result{Error: "memory store is not configured"}, nil
	}
	var a saveArgs
	if err := json.Unmarshal(args, &a); err != nil {
		return tools.Result{Error: fmt.Sprintf("invalid arguments: %v", err)}, nil
	}

	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "save"
	}

	switch action {
	case "save":
		var sid string
		if t.SessionID != nil {
			sid = t.SessionID()
		}
		rec, err := t.Store.Save(SaveInput{
			Scope:         a.Scope,
			Workspace:     t.WorkspaceRoot,
			Kind:          a.Kind,
			Title:         a.Title,
			Content:       a.Content,
			Tags:          a.Tags,
			Confidence:    a.Confidence,
			SourceSession: sid,
		})
		if err != nil {
			return tools.Result{Error: err.Error()}, nil
		}
		b, err := json.Marshal(rec)
		if err != nil {
			return tools.Result{}, err
		}
		return tools.Result{Output: fmt.Sprintf("Saved memory %s (%s/%s).", rec.ID, rec.Scope, rec.Kind), Data: b}, nil

	case "forget":
		id := strings.TrimSpace(a.ID)
		if id == "" {
			return tools.Result{Error: "id is required for forget"}, nil
		}
		if err := t.Store.Archive(id); err != nil {
			return tools.Result{Error: err.Error()}, nil
		}
		return tools.Result{Output: fmt.Sprintf("Archived memory %s.", id)}, nil

	case "feedback":
		id := strings.TrimSpace(a.ID)
		if id == "" {
			return tools.Result{Error: "id is required for feedback"}, nil
		}
		if a.Helpful == nil {
			return tools.Result{Error: "helpful is required for feedback"}, nil
		}
		if err := t.Store.RecordOutcome([]string{id}, *a.Helpful); err != nil {
			return tools.Result{Error: err.Error()}, nil
		}
		label := "harmful"
		if *a.Helpful {
			label = "helpful"
		}
		return tools.Result{Output: fmt.Sprintf("Recorded %s feedback for memory %s.", label, id)}, nil

	default:
		return tools.Result{Error: fmt.Sprintf("unknown action %q (expected save, forget, or feedback)", a.Action)}, nil
	}
}

// RegisterTools registers memory_recall and memory_save on registry.
func RegisterTools(registry *tools.Registry, store *Store, workspaceRoot string, sessionID func() string) error {
	if registry == nil {
		return fmt.Errorf("tool registry is required")
	}
	if store == nil {
		return fmt.Errorf("memory store is required")
	}
	if err := registry.Register(&RecallTool{Store: store, WorkspaceRoot: workspaceRoot}); err != nil {
		return err
	}
	if err := registry.Register(&SaveTool{Store: store, WorkspaceRoot: workspaceRoot, SessionID: sessionID}); err != nil {
		registry.Unregister("memory_recall")
		return err
	}
	return nil
}
