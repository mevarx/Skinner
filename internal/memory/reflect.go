package memory

import (
	"fmt"
	"strings"
)

const (
	maxErrorSignatureRunes = 140
	autoPruneThreshold     = 200
	autoPruneMaxAgeDays    = 90
	autoPruneMinConfidence = 0.35
)

// ToolOutcome captures the outcome of one tool invocation within a turn.
type ToolOutcome struct {
	Name            string
	IsError         bool
	ErrorSummary    string
	RedteamCheck    string
	RedteamVerdict  string
	RedteamRules    []string
	RedteamFindings int
}

// TurnSignal captures deterministic signals from a completed agent turn for
// memory outcome reinforcement and lesson extraction.
type TurnSignal struct {
	Workspace              string
	SessionID              string
	Persona                string
	UserGoal               string
	RecalledIDs            []string
	Tools                  []ToolOutcome
	LoopGuardStopped       bool
	LoopGuardReason        string
	VerifyFailedThenPassed bool
	FinalVerifyPassed      bool
	FinalVerifyFailed      bool
	TurnError              string
}

// ReflectionResult summarizes updates made by Reflect.
type ReflectionResult struct {
	Reinforced int
	Penalized  int
	Saved      []string
	Pruned     int
}

// Reflect deterministically reinforces/penalizes recalled memories, extracts
// high-signal redacted lessons, and auto-prunes when workspace active count exceeds 200.
func Reflect(store *Store, sig TurnSignal) (ReflectionResult, error) {
	var res ReflectionResult
	if store == nil {
		return res, fmt.Errorf("memory store is required")
	}

	uniqueRecalled := uniqueNonEmpty(sig.RecalledIDs)
	if len(uniqueRecalled) > 0 {
		switch {
		case sig.LoopGuardStopped || sig.FinalVerifyFailed:
			if err := store.RecordOutcome(uniqueRecalled, false); err != nil {
				return res, err
			}
			res.Penalized = len(uniqueRecalled)
		case sig.TurnError == "" && !sig.LoopGuardStopped && !sig.FinalVerifyFailed:
			if err := store.RecordOutcome(uniqueRecalled, true); err != nil {
				return res, err
			}
			res.Reinforced = len(uniqueRecalled)
		}
	}

	saveLesson := func(kind, title, content string, tags []string, conf float64) error {
		rec, err := store.Save(SaveInput{
			Scope:         ScopeWorkspace,
			Workspace:     sig.Workspace,
			Kind:          kind,
			Title:         title,
			Content:       content,
			Tags:          tags,
			Confidence:    conf,
			SourceSession: sig.SessionID,
		})
		if err != nil {
			return err
		}
		res.Saved = append(res.Saved, rec.ID)
		return nil
	}

	// 1. Verification failed earlier in the turn and subsequently passed.
	if sig.VerifyFailedThenPassed {
		toolNames := uniqueToolNames(sig.Tools)
		content := "Verification failed initially and recovered after subsequent edits."
		if len(toolNames) > 0 {
			content = fmt.Sprintf("Verification failed initially and passed after using: %s.", strings.Join(toolNames, ", "))
		}
		tags := []string{"verification", "recovery"}
		if p := strings.TrimSpace(sig.Persona); p != "" {
			tags = append(tags, p)
		}
		if err := saveLesson(KindLesson, "Verification recovery pattern", content, tags, 0.72); err != nil {
			return res, err
		}
	}

	// 2. Tool error followed by a later success of the same tool.
	lastErrByTool := make(map[string]string)
	savedRecovery := make(map[string]bool)
	for _, outcome := range sig.Tools {
		name := strings.TrimSpace(outcome.Name)
		if name == "" {
			continue
		}
		if outcome.IsError {
			lastErrByTool[name] = shortenSignature(outcome.ErrorSummary)
			continue
		}
		errSig, hadErr := lastErrByTool[name]
		if !hadErr {
			continue
		}
		delete(lastErrByTool, name)
		if savedRecovery[name] {
			continue
		}
		savedRecovery[name] = true
		title := "Recovered from " + name + " failure"
		content := fmt.Sprintf("Tool %s succeeded after an earlier failure.", name)
		if errSig != "" {
			content = fmt.Sprintf("Tool %s recovered after error signature: %s", name, errSig)
		}
		if err := saveLesson(KindLesson, title, content, []string{"tool-recovery", name}, 0.68); err != nil {
			return res, err
		}
	}

	// 3. Loop-guard stall.
	if sig.LoopGuardStopped {
		reason := shortenSignature(sig.LoopGuardReason)
		if reason == "" {
			if names := uniqueToolNames(sig.Tools); len(names) > 0 {
				reason = "repeated calls involving " + strings.Join(names, ", ")
			} else {
				reason = "repeated non-progressing tool calls"
			}
		}
		content := fmt.Sprintf("Turn was stopped by loop guard: %s. Change strategy or inspect state before retrying.", reason)
		tags := []string{"loop-guard", "stall"}
		if err := saveLesson(KindLesson, "Avoid loop-guard stall", content, tags, 0.75); err != nil {
			return res, err
		}
	}

	// 4. Red-team gate actionable checklist gaps.
	var gateRules []string
	seenGateRule := make(map[string]bool)
	for _, outcome := range sig.Tools {
		isGate := outcome.Name == "redteam_gate" || outcome.RedteamCheck == "gate"
		if !isGate || !strings.EqualFold(strings.TrimSpace(outcome.RedteamVerdict), "actionable") {
			continue
		}
		for _, rule := range outcome.RedteamRules {
			r := strings.TrimSpace(redactText(rule))
			if r == "" || seenGateRule[r] {
				continue
			}
			seenGateRule[r] = true
			gateRules = append(gateRules, r)
		}
	}
	if len(gateRules) > 0 {
		content := fmt.Sprintf(
			"Include these red-team gate requirements proactively in future exploit/verifier/scribe turns: %s.",
			strings.Join(gateRules, ", "),
		)
		tags := []string{"redteam", "gate", "exploit", "verifier", "scribe"}
		if err := saveLesson(KindPlaybook, "Red-team gate checklist gap", content, tags, 0.78); err != nil {
			return res, err
		}
	}

	// Auto-prune if workspace active memories exceed threshold.
	st, err := store.Stats(sig.Workspace)
	if err != nil {
		return res, err
	}
	if st.WorkspaceActive > autoPruneThreshold {
		pruned, err := store.Prune(autoPruneMaxAgeDays, autoPruneMinConfidence)
		if err != nil {
			return res, err
		}
		res.Pruned = pruned
	}

	return res, nil
}

func shortenSignature(s string) string {
	s = strings.TrimSpace(redactText(s))
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) <= maxErrorSignatureRunes {
		return s
	}
	return string(runes[:maxErrorSignatureRunes-3]) + "..."
}

func uniqueNonEmpty(items []string) []string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func uniqueToolNames(outcomes []ToolOutcome) []string {
	seen := make(map[string]bool, len(outcomes))
	var out []string
	for _, o := range outcomes {
		name := strings.TrimSpace(o.Name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}
