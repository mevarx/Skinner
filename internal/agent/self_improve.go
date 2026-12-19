package agent

import (
	"encoding/json"
	"log/slog"
	"strings"

	"github.com/mevarx/Skinner/internal/memory"
	"github.com/mevarx/Skinner/internal/provider"
	"github.com/mevarx/Skinner/internal/tools"
)

// MemorySettings carries persistent memory and self-improvement configuration
// from cmd/skinner into UI runners (plain REPL, headless, and TUI).
type MemorySettings struct {
	Store          *memory.Store
	SelfImprove    bool
	MaxRecallItems int
	MaxPromptBytes int
}

const maxToolErrorSummaryRunes = 160

func (a *AgentLoop) recallMemoryBlock(query string) (string, []string) {
	if a.Memory == nil || a.FocusedEdits {
		return "", nil
	}
	limit := a.MaxRecallItems
	if limit <= 0 {
		limit = memory.DefaultRecallLimit
	}
	maxBytes := a.MaxPromptBytes
	if maxBytes <= 0 {
		maxBytes = memory.DefaultPromptBytes
	}
	records, err := a.Memory.Recall(memory.RecallOptions{
		Workspace:       a.WorkspaceRoot,
		Query:           query,
		Limit:           limit,
		IncludeFallback: true,
	})
	if err != nil {
		slog.Debug("memory recall failed", "error", err)
		return "", nil
	}
	if len(records) == 0 {
		return "", nil
	}
	ids := make([]string, 0, len(records))
	for _, r := range records {
		ids = append(ids, r.ID)
	}
	return memory.FormatPromptBlock(records, maxBytes), ids
}

func (a *AgentLoop) recordToolSignal(m *turnMetrics, tc provider.ToolCall, res tools.Result, callErr error) {
	if m == nil || a.Memory == nil || !a.SelfImprove || a.isChildAgent {
		return
	}
	outcome := memory.ToolOutcome{
		Name:    tc.Name,
		IsError: callErr != nil || res.Error != "",
	}
	if callErr != nil {
		outcome.ErrorSummary = truncateRunes(callErr.Error(), maxToolErrorSummaryRunes)
	} else if res.Error != "" {
		outcome.ErrorSummary = truncateRunes(res.Error, maxToolErrorSummaryRunes)
	}
	if strings.HasPrefix(tc.Name, "redteam_") && len(res.Data) > 0 {
		var rt struct {
			Check    string `json:"check"`
			Verdict  string `json:"verdict"`
			Findings []struct {
				Rule string `json:"rule"`
			} `json:"findings"`
		}
		if json.Unmarshal(res.Data, &rt) == nil {
			outcome.RedteamCheck = rt.Check
			outcome.RedteamVerdict = rt.Verdict
			outcome.RedteamFindings = len(rt.Findings)
			if len(rt.Findings) > 0 {
				rules := make([]string, 0, len(rt.Findings))
				for _, f := range rt.Findings {
					if r := strings.TrimSpace(f.Rule); r != "" {
						rules = append(rules, r)
					}
				}
				outcome.RedteamRules = rules
			}
		}
	}
	m.toolOutcomes = append(m.toolOutcomes, outcome)
}

func (a *AgentLoop) reflectOnTurn(m *turnMetrics, userInput string, turnErr error) {
	if a.Memory == nil || !a.SelfImprove || a.isChildAgent || m == nil {
		return
	}
	errText := ""
	if turnErr != nil {
		errText = turnErr.Error()
	}
	sig := memory.TurnSignal{
		Workspace:              a.WorkspaceRoot,
		SessionID:              "",
		Persona:                personaLabel(a.Persona),
		UserGoal:               userInput,
		RecalledIDs:            m.recalledMemoryIDs,
		Tools:                  m.toolOutcomes,
		LoopGuardStopped:       m.loopGuardStopped,
		LoopGuardReason:        m.loopGuardReason,
		VerifyFailedThenPassed: m.verifyFailedOnce && (m.verification == VerifyPassed || (m.finalVerification != nil && m.finalVerification.Status == VerifyPassed)),
		FinalVerifyPassed:      m.verification == VerifyPassed || (m.finalVerification != nil && m.finalVerification.Status == VerifyPassed),
		FinalVerifyFailed:      m.verification == VerifyFailed || m.goEditErrors || (m.finalVerification != nil && m.finalVerification.Status == VerifyFailed),
		TurnError:              errText,
	}
	if a.Session != nil {
		sig.SessionID = a.Session.ID()
	}
	res, err := memory.Reflect(a.Memory, sig)
	if err != nil {
		slog.Debug("memory reflection failed", "error", err)
		return
	}
	if res.Reinforced > 0 || res.Penalized > 0 || len(res.Saved) > 0 || res.Pruned > 0 {
		slog.Debug("memory reflection completed",
			"reinforced", res.Reinforced,
			"penalized", res.Penalized,
			"saved", len(res.Saved),
			"pruned", res.Pruned,
		)
	}
}

func truncateRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return strings.TrimSpace(string(runes[:max]))
}

func personaLabel(persona string) string {
	trimmed := strings.TrimSpace(persona)
	if trimmed == "" {
		return ""
	}
	if idx := strings.IndexByte(trimmed, '\n'); idx > 0 {
		trimmed = trimmed[:idx]
	}
	return truncateRunes(trimmed, 64)
}
