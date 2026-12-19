package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mevarx/Skinner/internal/tools"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "memory.db")
	store, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dbPath
}

func TestStoreReopenPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sub", "memory.db")
	s1, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	ws := filepath.Join(t.TempDir(), "repo")
	saved, err := s1.Save(SaveInput{
		Scope:         ScopeWorkspace,
		Workspace:     ws,
		Kind:          KindPlaybook,
		Title:         "Run go vet before test",
		Content:       "Always run go vet ./internal/... before executing unit tests.",
		Tags:          []string{"Go", "Testing", "go"},
		Confidence:    0.85,
		SourceSession: "sess_1",
	})
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if !strings.HasPrefix(saved.ID, "MEM-") || len(saved.ID) != 12 {
		t.Fatalf("unexpected memory ID format: %q", saved.ID)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	s2, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("reopen NewStore failed: %v", err)
	}
	defer s2.Close()

	got, err := s2.Get(saved.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got == nil {
		t.Fatalf("expected persisted record %s, got nil", saved.ID)
	}
	if got.Title != saved.Title || got.Content != saved.Content || got.Kind != KindPlaybook {
		t.Fatalf("persisted record mismatch: got %+v want %+v", got, saved)
	}
	if got.Workspace != NormalizeWorkspace(ws) {
		t.Fatalf("workspace mismatch: got %q want %q", got.Workspace, NormalizeWorkspace(ws))
	}
	if len(got.Tags) != 2 || got.Tags[0] != "go" || got.Tags[1] != "testing" {
		t.Fatalf("tags not deduplicated/normalized: %#v", got.Tags)
	}
	if math.Abs(got.Confidence-0.85) > 1e-6 {
		t.Fatalf("confidence mismatch: got %v want 0.85", got.Confidence)
	}
	if got.SourceSession != "sess_1" {
		t.Fatalf("source session mismatch: got %q", got.SourceSession)
	}
}

func TestStoreSecretRedaction(t *testing.T) {
	store, _ := openTestStore(t)

	awsKey := "AKIA1234567890ABCDEF"
	bearer := "opaque_bearer_secret_token_98765"
	password := "SuperSecretPass!42"

	rec, err := store.Save(SaveInput{
		Scope:         ScopeGlobal,
		Kind:          KindFinding,
		Title:         "Leak check " + awsKey,
		Content:       fmt.Sprintf("Authorization: Bearer %s and password=%s", bearer, password),
		Tags:          []string{"aws", awsKey, "auth"},
		SourceSession: "password=" + password,
	})
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	blob := rec.Title + "\n" + rec.Content + "\n" + strings.Join(rec.Tags, " ") + "\n" + rec.SourceSession
	for _, secret := range []string{awsKey, bearer, password} {
		if strings.Contains(blob, secret) {
			t.Fatalf("raw secret %q leaked into stored record: %s", secret, blob)
		}
	}
	if !strings.Contains(rec.Content, "***REDACTED***") {
		t.Fatalf("expected redaction marker in content: %q", rec.Content)
	}
}

func TestStoreWorkspaceIsolationAndGlobalSharing(t *testing.T) {
	store, _ := openTestStore(t)
	wsA := filepath.Join(t.TempDir(), "alpha")
	wsB := filepath.Join(t.TempDir(), "beta")

	memA, err := store.Save(SaveInput{
		Scope:     ScopeWorkspace,
		Workspace: wsA,
		Kind:      KindFact,
		Title:     "Alpha build flag",
		Content:   "Alpha uses -tags=alpha",
	})
	if err != nil {
		t.Fatalf("save alpha: %v", err)
	}
	memB, err := store.Save(SaveInput{
		Scope:     ScopeWorkspace,
		Workspace: wsB,
		Kind:      KindFact,
		Title:     "Beta build flag",
		Content:   "Beta uses -tags=beta",
	})
	if err != nil {
		t.Fatalf("save beta: %v", err)
	}
	memG, err := store.Save(SaveInput{
		Scope:   ScopeGlobal,
		Kind:    KindPreference,
		Title:   "Output style",
		Content: "Prefer concise build flags summary.",
	})
	if err != nil {
		t.Fatalf("save global: %v", err)
	}

	gotA, err := store.Recall(RecallOptions{Workspace: wsA, Scope: "all"})
	if err != nil {
		t.Fatalf("recall A: %v", err)
	}
	idsA := recordIDSet(gotA)
	if !idsA[memA.ID] || !idsA[memG.ID] || idsA[memB.ID] {
		t.Fatalf("unexpected recall set for workspace A: %#v", idsA)
	}

	gotWSOnly, err := store.Recall(RecallOptions{Workspace: wsA, Scope: ScopeWorkspace})
	if err != nil {
		t.Fatalf("recall workspace only: %v", err)
	}
	if len(gotWSOnly) != 1 || gotWSOnly[0].ID != memA.ID {
		t.Fatalf("expected only %s, got %+v", memA.ID, gotWSOnly)
	}

	gotGlobalOnly, err := store.Recall(RecallOptions{Workspace: wsA, Scope: ScopeGlobal})
	if err != nil {
		t.Fatalf("recall global only: %v", err)
	}
	if len(gotGlobalOnly) != 1 || gotGlobalOnly[0].ID != memG.ID {
		t.Fatalf("expected only %s, got %+v", memG.ID, gotGlobalOnly)
	}
}

func TestStoreDeduplicatingUpsertAndUnarchive(t *testing.T) {
	store, _ := openTestStore(t)
	ws := filepath.Join(t.TempDir(), "repo")

	first, err := store.Save(SaveInput{
		Scope:         ScopeWorkspace,
		Workspace:     ws,
		Kind:          KindLesson,
		Title:         "SQLite WAL retry",
		Content:       "Retry busy errors briefly.",
		Tags:          []string{"sqlite"},
		Confidence:    0.70,
		SourceSession: "sess_1",
	})
	if err != nil {
		t.Fatalf("first save: %v", err)
	}
	if err := store.Archive(first.ID); err != nil {
		t.Fatalf("archive: %v", err)
	}

	second, err := store.Save(SaveInput{
		Scope:     ScopeWorkspace,
		Workspace: ws,
		Kind:      KindLesson,
		Title:     "  sqlite wal retry  ",
		Content:   "Retry busy errors up to 20 times with backoff.",
		Tags:      []string{"sqlite", "concurrency"},
	})
	if err != nil {
		t.Fatalf("second save: %v", err)
	}

	if second.ID != first.ID {
		t.Fatalf("expected upsert to keep ID %s, got %s", first.ID, second.ID)
	}
	if second.Archived {
		t.Fatalf("expected upsert to unarchive record")
	}
	if math.Abs(second.Confidence-0.73) > 1e-6 {
		t.Fatalf("expected confidence 0.73 after upsert bump, got %v", second.Confidence)
	}
	if second.SourceSession != "sess_1" {
		t.Fatalf("expected existing source_session preserved, got %q", second.SourceSession)
	}
	if len(second.Tags) != 2 || second.Tags[0] != "sqlite" || second.Tags[1] != "concurrency" {
		t.Fatalf("expected merged tags, got %#v", second.Tags)
	}
	if !strings.Contains(second.Content, "20 times") {
		t.Fatalf("expected updated content, got %q", second.Content)
	}
}

func TestStoreUTF8Truncation(t *testing.T) {
	store, _ := openTestStore(t)
	longTitle := strings.Repeat("語", 150)   // 450 bytes
	longContent := strings.Repeat("🚀", 700) // 2800 bytes
	longTags := make([]string, 0, 50)
	for i := range 50 {
		longTags = append(longTags, fmt.Sprintf("tag-%02d-abcdef", i))
	}

	rec, err := store.Save(SaveInput{
		Scope:   ScopeGlobal,
		Kind:    KindFact,
		Title:   longTitle,
		Content: longContent,
		Tags:    longTags,
	})
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if len(rec.Title) > MaxTitleBytes || !utf8.ValidString(rec.Title) {
		t.Fatalf("title invalid/too long: len=%d valid=%v", len(rec.Title), utf8.ValidString(rec.Title))
	}
	if len(rec.Content) > MaxContentBytes || !utf8.ValidString(rec.Content) {
		t.Fatalf("content invalid/too long: len=%d valid=%v", len(rec.Content), utf8.ValidString(rec.Content))
	}
	tagsJSON, _ := json.Marshal(rec.Tags)
	if len(tagsJSON) > MaxTagsBytes {
		t.Fatalf("tags JSON exceeded MaxTagsBytes: len=%d limit=%d", len(tagsJSON), MaxTagsBytes)
	}
}

func TestStoreRankedRecallAndFallback(t *testing.T) {
	store, _ := openTestStore(t)
	ws := filepath.Join(t.TempDir(), "repo")

	contentHit, err := store.Save(SaveInput{
		Scope:      ScopeWorkspace,
		Workspace:  ws,
		Kind:       KindFact,
		Title:      "General note",
		Content:    "Mentions kerberos once in body.",
		Confidence: 0.70,
	})
	if err != nil {
		t.Fatalf("save contentHit: %v", err)
	}
	tagHit, err := store.Save(SaveInput{
		Scope:      ScopeWorkspace,
		Workspace:  ws,
		Kind:       KindFact,
		Title:      "Domain auth note",
		Content:    "Ticket renewal notes.",
		Tags:       []string{"kerberos"},
		Confidence: 0.70,
	})
	if err != nil {
		t.Fatalf("save tagHit: %v", err)
	}
	titleHit, err := store.Save(SaveInput{
		Scope:      ScopeWorkspace,
		Workspace:  ws,
		Kind:       KindFact,
		Title:      "Kerberos roasting check",
		Content:    "Validate SPN exposure.",
		Confidence: 0.70,
	})
	if err != nil {
		t.Fatalf("save titleHit: %v", err)
	}

	got, err := store.Recall(RecallOptions{Workspace: ws, Query: "kerberos"})
	if err != nil {
		t.Fatalf("recall kerberos: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 matches, got %d", len(got))
	}
	if got[0].ID != titleHit.ID || got[1].ID != tagHit.ID || got[2].ID != contentHit.ID {
		t.Fatalf("unexpected ranking order: got [%s, %s, %s], want [%s, %s, %s]",
			got[0].ID, got[1].ID, got[2].ID, titleHit.ID, tagHit.ID, contentHit.ID)
	}

	// Query miss without fallback returns empty.
	miss, err := store.Recall(RecallOptions{Workspace: ws, Query: "nonexistentterm"})
	if err != nil {
		t.Fatalf("recall miss: %v", err)
	}
	if len(miss) != 0 {
		t.Fatalf("expected empty result on query miss, got %d", len(miss))
	}

	// Query miss with fallback returns active records.
	fallback, err := store.Recall(RecallOptions{Workspace: ws, Query: "nonexistentterm", IncludeFallback: true, Limit: 2})
	if err != nil {
		t.Fatalf("recall fallback: %v", err)
	}
	if len(fallback) != 2 {
		t.Fatalf("expected 2 fallback records, got %d", len(fallback))
	}
}

func TestStoreOutcomeReinforcementAndAutoArchive(t *testing.T) {
	store, _ := openTestStore(t)

	good, err := store.Save(SaveInput{Scope: ScopeGlobal, Kind: KindFact, Title: "Helpful tip", Content: "Works reliably.", Confidence: 0.70})
	if err != nil {
		t.Fatalf("save good: %v", err)
	}
	// Duplicate ID in one call should only count once.
	if err := store.RecordOutcome([]string{good.ID, good.ID}, true); err != nil {
		t.Fatalf("record helpful: %v", err)
	}
	gotGood, _ := store.Get(good.ID)
	if gotGood.UseCount != 1 || gotGood.HelpfulCount != 1 || gotGood.LastUsedAt == nil {
		t.Fatalf("unexpected helpful stats: %+v", gotGood)
	}
	if math.Abs(gotGood.Confidence-0.75) > 1e-6 {
		t.Fatalf("expected confidence 0.75, got %v", gotGood.Confidence)
	}

	bad, err := store.Save(SaveInput{Scope: ScopeGlobal, Kind: KindLesson, Title: "Bad tip", Content: "Causes regressions.", Confidence: 0.35})
	if err != nil {
		t.Fatalf("save bad: %v", err)
	}
	// 0.35 -> 0.23 (harm=1, active) -> 0.11 (harm=2, active) -> 0.05 (harm=3, archived!)
	for i := 1; i <= 3; i++ {
		if err := store.RecordOutcome([]string{bad.ID}, false); err != nil {
			t.Fatalf("record harmful #%d: %v", i, err)
		}
		cur, _ := store.Get(bad.ID)
		if i < 3 && cur.Archived {
			t.Fatalf("did not expect archive before 3 harmful outcomes (step %d): %+v", i, cur)
		}
		if i == 3 {
			if !cur.Archived {
				t.Fatalf("expected auto-archive after 3 harmful outcomes with low confidence: %+v", cur)
			}
			if math.Abs(cur.Confidence-0.05) > 1e-6 {
				t.Fatalf("expected confidence floored at 0.05, got %v", cur.Confidence)
			}
		}
	}
}

func TestStorePruneAndStatsAndDelete(t *testing.T) {
	store, _ := openTestStore(t)
	ws := filepath.Join(t.TempDir(), "repo")

	lowConf, err := store.Save(SaveInput{Scope: ScopeWorkspace, Workspace: ws, Kind: KindFact, Title: "Low conf", Content: "Weak.", Confidence: 0.15})
	if err != nil {
		t.Fatalf("save lowConf: %v", err)
	}
	staleUnused, err := store.Save(SaveInput{Scope: ScopeWorkspace, Workspace: ws, Kind: KindFact, Title: "Stale unused", Content: "Old.", Confidence: 0.30})
	if err != nil {
		t.Fatalf("save staleUnused: %v", err)
	}
	staleUsed, err := store.Save(SaveInput{Scope: ScopeWorkspace, Workspace: ws, Kind: KindFact, Title: "Stale used", Content: "Kept.", Confidence: 0.30})
	if err != nil {
		t.Fatalf("save staleUsed: %v", err)
	}
	fresh, err := store.Save(SaveInput{Scope: ScopeWorkspace, Workspace: ws, Kind: KindFact, Title: "Fresh", Content: "Keep.", Confidence: 0.30})
	if err != nil {
		t.Fatalf("save fresh: %v", err)
	}
	oldTime := time.Now().UTC().AddDate(0, 0, -120)
	if _, err := store.db.Exec(`UPDATE memories SET updated_at = ? WHERE id = ?`, oldTime, staleUnused.ID); err != nil {
		t.Fatalf("backdate staleUnused: %v", err)
	}
	if _, err := store.db.Exec(`UPDATE memories SET updated_at = ?, use_count = 1 WHERE id = ?`, oldTime, staleUsed.ID); err != nil {
		t.Fatalf("backdate staleUsed: %v", err)
	}

	pruned, err := store.Prune(90, 0.35)
	if err != nil {
		t.Fatalf("Prune failed: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("expected 2 pruned records, got %d", pruned)
	}

	for _, tc := range []struct {
		id       string
		archived bool
	}{
		{lowConf.ID, true},
		{staleUnused.ID, true},
		{staleUsed.ID, false},
		{fresh.ID, false},
	} {
		rec, _ := store.Get(tc.id)
		if rec.Archived != tc.archived {
			t.Fatalf("record %s archived=%v, want %v", tc.id, rec.Archived, tc.archived)
		}
	}

	st, err := store.Stats(ws)
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if st.Total != 4 || st.Active != 2 || st.Archived != 2 || st.WorkspaceActive != 2 || st.GlobalActive != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	if err := store.Delete(lowConf.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	gone, err := store.Get(lowConf.ID)
	if err != nil || gone != nil {
		t.Fatalf("expected deleted record to be nil, got %+v err=%v", gone, err)
	}
}

func TestFormatPromptBlockCapAndSanitize(t *testing.T) {
	records := []Record{
		{
			ID:         "MEM-00000001",
			Kind:       KindPlaybook,
			Confidence: 0.91,
			Title:      "Title\x1b[31mRED\x1b[0m\nLine2",
			Content:    "Body with\tcontrol\x07chars " + strings.Repeat("x", 120),
		},
		{
			ID:         "MEM-00000002",
			Kind:       KindLesson,
			Confidence: 0.80,
			Title:      "Second item",
			Content:    strings.Repeat("y", 200),
		},
	}

	block := FormatPromptBlock(records, 180)
	if len(block) > 180 {
		t.Fatalf("prompt block exceeded maxBytes: len=%d", len(block))
	}
	if strings.Contains(block, "\x1b") || strings.Contains(block, "\x07") {
		t.Fatalf("control/ANSI escape not sanitized: %q", block)
	}
	if !strings.HasPrefix(block, "- [MEM-00000001|playbook|conf=0.91] TitleRED Line2:") {
		t.Fatalf("unexpected formatted prefix: %q", block)
	}
}

func TestToolsRecallAndSave(t *testing.T) {
	store, _ := openTestStore(t)
	ws := filepath.Join(t.TempDir(), "repo")
	reg := tools.NewRegistry()
	if err := RegisterTools(reg, store, ws, func() string { return "sess_tool" }); err != nil {
		t.Fatalf("RegisterTools failed: %v", err)
	}

	recallTool, ok := reg.Get("memory_recall").(*RecallTool)
	if !ok {
		t.Fatalf("memory_recall not registered")
	}
	if recallTool.RequiresApproval() || !recallTool.ReadOnly() {
		t.Fatalf("memory_recall must have RequiresApproval=false and ReadOnly=true")
	}
	saveTool, ok := reg.Get("memory_save").(*SaveTool)
	if !ok {
		t.Fatalf("memory_save not registered")
	}
	if saveTool.RequiresApproval() || saveTool.ReadOnly() {
		t.Fatalf("memory_save must have RequiresApproval=false and ReadOnly=false")
	}

	res, err := saveTool.Execute(context.Background(), json.RawMessage(`{
		"action":"save",
		"kind":"playbook",
		"title":"Check gate rules",
		"content":"Always include proof before calling scribe.",
		"tags":["redteam","gate"],
		"confidence":0.8
	}`))
	if err != nil || res.Error != "" {
		t.Fatalf("memory_save failed: res=%+v err=%v", res, err)
	}
	var saved Record
	if err := json.Unmarshal(res.Data, &saved); err != nil {
		t.Fatalf("unmarshal saved record: %v", err)
	}
	if saved.SourceSession != "sess_tool" {
		t.Fatalf("expected source_session sess_tool, got %q", saved.SourceSession)
	}

	recallRes, err := recallTool.Execute(context.Background(), json.RawMessage(`{"query":"gate","scope":"workspace","limit":5}`))
	if err != nil || recallRes.Error != "" {
		t.Fatalf("memory_recall failed: res=%+v err=%v", recallRes, err)
	}
	var payload struct {
		Memories []Record `json:"memories"`
		Count    int      `json:"count"`
	}
	if err := json.Unmarshal([]byte(recallRes.Output), &payload); err != nil {
		t.Fatalf("unmarshal recall payload: %v", err)
	}
	if payload.Count != 1 || len(payload.Memories) != 1 || payload.Memories[0].ID != saved.ID {
		t.Fatalf("unexpected recall payload: %+v", payload)
	}

	fbRes, err := saveTool.Execute(context.Background(), json.RawMessage(fmt.Sprintf(`{"action":"feedback","id":%q,"helpful":true}`, saved.ID)))
	if err != nil || fbRes.Error != "" {
		t.Fatalf("feedback failed: res=%+v err=%v", fbRes, err)
	}
	afterFB, _ := store.Get(saved.ID)
	if afterFB.HelpfulCount != 1 {
		t.Fatalf("expected helpful_count=1, got %+v", afterFB)
	}

	fgRes, err := saveTool.Execute(context.Background(), json.RawMessage(fmt.Sprintf(`{"action":"forget","id":%q}`, saved.ID)))
	if err != nil || fgRes.Error != "" {
		t.Fatalf("forget failed: res=%+v err=%v", fgRes, err)
	}
	afterFG, _ := store.Get(saved.ID)
	if !afterFG.Archived {
		t.Fatalf("expected archived=true after forget, got %+v", afterFG)
	}
}

func TestReflectAllPatternsAndOutcomes(t *testing.T) {
	store, _ := openTestStore(t)
	ws := filepath.Join(t.TempDir(), "repo")

	recalled, err := store.Save(SaveInput{
		Scope:      ScopeWorkspace,
		Workspace:  ws,
		Kind:       KindFact,
		Title:      "Existing memory",
		Content:    "Used in turn.",
		Confidence: 0.70,
	})
	if err != nil {
		t.Fatalf("save recalled: %v", err)
	}

	// Clean turn with all 4 lesson patterns (Wait: loop guard triggers penalty too; test reinforce separately first).
	cleanRes, err := Reflect(store, TurnSignal{
		Workspace:              ws,
		SessionID:              "sess_clean",
		Persona:                "verifier",
		RecalledIDs:            []string{recalled.ID},
		VerifyFailedThenPassed: true,
		FinalVerifyPassed:      true,
		Tools: []ToolOutcome{
			{Name: "shell", IsError: true, ErrorSummary: "Authorization: Bearer secret_tok_123456 " + strings.Repeat("err ", 60)},
			{Name: "shell", IsError: false},
			{Name: "redteam_gate", RedteamCheck: "gate", RedteamVerdict: "actionable", RedteamRules: []string{"reproduction_steps", "evidence_hash", "reproduction_steps"}},
		},
	})
	if err != nil {
		t.Fatalf("Reflect clean failed: %v", err)
	}
	if cleanRes.Reinforced != 1 || cleanRes.Penalized != 0 {
		t.Fatalf("expected reinforced=1 penalized=0, got %+v", cleanRes)
	}
	if len(cleanRes.Saved) != 3 {
		t.Fatalf("expected 3 saved lessons/playbooks (verify recovery, tool recovery, redteam gate), got %+v", cleanRes)
	}

	allRecs, err := store.List(ws, ScopeWorkspace, false, 20)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	byTitle := make(map[string]Record, len(allRecs))
	for _, r := range allRecs {
		byTitle[r.Title] = r
		if strings.Contains(r.Content, "secret_tok_123456") {
			t.Fatalf("secret leaked in reflected lesson: %+v", r)
		}
	}
	if _, ok := byTitle["Verification recovery pattern"]; !ok {
		t.Fatalf("missing Verification recovery pattern lesson: %+v", byTitle)
	}
	shellLesson, ok := byTitle["Recovered from shell failure"]
	if !ok {
		t.Fatalf("missing Recovered from shell failure lesson: %+v", byTitle)
	}
	if !strings.Contains(shellLesson.Content, "***REDACTED***") {
		t.Fatalf("expected redacted token in shell recovery lesson: %q", shellLesson.Content)
	}
	// Signature portion after prefix must be <= 140 runes.
	parts := strings.SplitN(shellLesson.Content, "error signature: ", 2)
	if len(parts) != 2 || utf8.RuneCountInString(parts[1]) > 140 {
		t.Fatalf("error signature not capped at 140 runes: %q", shellLesson.Content)
	}
	gatePlaybook, ok := byTitle["Red-team gate checklist gap"]
	if !ok || gatePlaybook.Kind != KindPlaybook {
		t.Fatalf("missing red-team gate playbook: %+v", gatePlaybook)
	}
	if !strings.Contains(gatePlaybook.Content, "reproduction_steps, evidence_hash") {
		t.Fatalf("expected deduplicated gate rules in playbook: %q", gatePlaybook.Content)
	}

	// Loop-guard stall penalizes recalled memory and saves stall lesson.
	stallRes, err := Reflect(store, TurnSignal{
		Workspace:        ws,
		SessionID:        "sess_stall",
		RecalledIDs:      []string{recalled.ID},
		LoopGuardStopped: true,
		LoopGuardReason:  "repeated calls to file_patch with password=mysecretpw1",
	})
	if err != nil {
		t.Fatalf("Reflect stall failed: %v", err)
	}
	if stallRes.Penalized != 1 || stallRes.Reinforced != 0 {
		t.Fatalf("expected penalized=1 reinforced=0, got %+v", stallRes)
	}
	if len(stallRes.Saved) != 1 {
		t.Fatalf("expected 1 loop-guard lesson saved, got %+v", stallRes)
	}
	stallRec, _ := store.Get(stallRes.Saved[0])
	if stallRec.Title != "Avoid loop-guard stall" || strings.Contains(stallRec.Content, "mysecretpw1") {
		t.Fatalf("unexpected stall lesson: %+v", stallRec)
	}

	updatedRecalled, _ := store.Get(recalled.ID)
	if updatedRecalled.HelpfulCount != 1 || updatedRecalled.HarmfulCount != 1 {
		t.Fatalf("expected helpful=1 harmful=1 on recalled memory, got %+v", updatedRecalled)
	}
}

func recordIDSet(records []Record) map[string]bool {
	out := make(map[string]bool, len(records))
	for _, r := range records {
		out[r.ID] = true
	}
	return out
}
