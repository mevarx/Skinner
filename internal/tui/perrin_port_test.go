package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/mevarx/Skinner/internal/agent"
)

func TestExplorationGroupsCollapseAndExpand(t *testing.T) {
	m := drive(newTestModel(nil), tea.WindowSizeMsg{Width: 100, Height: 30})
	m.addMessage(ChatMessage{Role: RoleTool, Label: "🔧 file_read", Content: "a.go", Done: true})
	m.addMessage(ChatMessage{Role: RoleTool, Label: "🔧 code_search", Content: "foo", Done: true})
	m.addMessage(ChatMessage{Role: RoleTool, Label: "🔧 memory_search", Content: "bar", Done: true})
	m.flushNow()

	collapsed := stripANSI(m.renderMessages())
	if !strings.Contains(collapsed, "3 explorations") || !strings.Contains(collapsed, "Space to expand") {
		t.Fatalf("expected collapsed exploration group header, got:\n%s", collapsed)
	}
	if strings.Contains(collapsed, "a.go") || strings.Contains(collapsed, "foo") {
		t.Fatalf("collapsed exploration group leaked child contents:\n%s", collapsed)
	}

	m.focusedItem = 0
	m.chatExpand()
	expanded := stripANSI(m.renderMessages())
	if !strings.Contains(expanded, "Space to collapse") || !strings.Contains(expanded, "a.go") || !strings.Contains(expanded, "foo") {
		t.Fatalf("expected expanded exploration group to show children, got:\n%s", expanded)
	}

	// Diff-bearing tool results stay outside exploration groups.
	m.addMessage(ChatMessage{Role: RoleTool, Label: "🔧 file_read", Content: "diff", Diff: "@@ -1 +1 @@\n-a\n+b", Done: true})
	if _, ok := explorationKind(m.messages[len(m.messages)-1]); ok {
		t.Fatal("diff-bearing tool message must not be grouped as exploration")
	}
}

func TestSidebarToggleCtrlB(t *testing.T) {
	m := drive(newTestModel(nil), tea.WindowSizeMsg{Width: 130, Height: 34})
	if m.sidebarOpen {
		t.Fatal("expected workspace sidebar to start closed (full-width conversation)")
	}
	if !m.layout().compact {
		t.Fatal("expected layout to be compact while sidebar is closed")
	}

	ctrlB := tea.KeyPressMsg{Code: 'b', Mod: tea.ModCtrl}
	m = drive(m, ctrlB)
	if !m.sidebarOpen || m.layout().compact {
		t.Fatal("expected Ctrl+B to open workspace sidebar at 130x34")
	}

	m = drive(m, ctrlB)
	if m.sidebarOpen || !m.layout().compact {
		t.Fatal("expected second Ctrl+B to close workspace sidebar")
	}

	small := drive(newTestModel(nil), tea.WindowSizeMsg{Width: 100, Height: 24})
	small = drive(small, ctrlB)
	if small.sidebarOpen {
		t.Fatal("Ctrl+B must not open sidebar on a terminal smaller than 120x30")
	}
}

func TestApprovalDialogSectionsAndHotkeys(t *testing.T) {
	m := drive(newTestModel(nil), tea.WindowSizeMsg{Width: 100, Height: 30})
	m.approvalReq = ApprovalRequest{
		ToolName: "shell_exec",
		Danger:   "destructive command",
		Args:     []byte(`{"command":"rm -rf tmp"}`),
		Preview:  "@@ -1 +1 @@\n-old\n+new",
	}
	m.approvalFocus = 1 // Deny
	view := stripANSI(m.renderApprovalModal())
	for _, want := range []string{"ACTION", "SCOPE", "DETAILS", "Approve once [y]", "Deny [n]", "Δ Changes"} {
		if !strings.Contains(view, want) {
			t.Errorf("approval modal missing %q:\n%s", want, view)
		}
	}
}

func TestCommandPaletteActionDescriptions(t *testing.T) {
	cases := []struct {
		item commandItem
		want string
	}{
		{commandItem{Name: "/theme", Desc: "Switch theme"}, "Opens theme picker"},
		{commandItem{Name: "/sessions", Desc: "Resume session"}, "Opens session picker"},
		{commandItem{Name: "/provider", Desc: "Configure provider"}, "Opens provider setup"},
		{commandItem{Name: "/clear", Desc: "Clear"}, "Clears screen and session history"},
		{commandItem{Name: "/help", Desc: "Show help"}, "Runs immediately"},
		{commandItem{Name: "/memory", Desc: "Manage memory", Usage: "/memory <list|add>"}, "Stages at prompt"},
	}
	for _, tc := range cases {
		if got := tc.item.Description(); !strings.Contains(got, tc.want) {
			t.Errorf("%s description = %q, want substring %q", tc.item.Name, got, tc.want)
		}
	}
}

func TestSubagentInspectorShowsOutcomeBeforeActions(t *testing.T) {
	m := drive(newTestModel(nil), tea.WindowSizeMsg{Width: 100, Height: 24})
	sv := &subagentView{
		id:       "w1",
		role:     "verifier",
		provider: "anthropic",
		model:    "claude",
		status:   agent.SubagentDone,
		task:     "Verify findings",
		summary:  "All 7 gate checks passed.",
		tools: []subagentToolEntry{
			{name: "redteam_gate", done: true, result: "ok"},
		},
		result: &agent.WorkerResult{Final: "All 7 gate checks passed."},
	}
	m.orch.byID = map[string]*subagentView{"w1": sv}
	m.orch.order = []string{"w1"}
	m.inspectedSubagentID = "w1"

	out := stripANSI(m.renderSubagentInspector(80, 14))
	sumIdx := strings.Index(out, "Summary:")
	actIdx := strings.Index(out, "Actions")
	if sumIdx < 0 || actIdx < 0 || sumIdx >= actIdx {
		t.Fatalf("expected Summary before Actions in inspector output:\n%s", out)
	}
}
