package offense

import (
	"strings"
	"testing"
)

func TestCatalogIsCompleteAndSingleLine(t *testing.T) {
	tools := Tools()
	if len(tools) < 50 {
		t.Fatalf("catalog is unexpectedly small: %d", len(tools))
	}
	seen := make(map[string]bool, len(tools))
	for _, tool := range tools {
		name := strings.TrimSpace(tool.Name)
		if name == "" || strings.TrimSpace(tool.Summary) == "" {
			t.Fatalf("incomplete catalog entry: %+v", tool)
		}
		if strings.ContainsAny(tool.Name, "\r\n") || strings.ContainsAny(tool.Summary, "\r\n") {
			t.Fatalf("catalog entry must stay on one line: %+v", tool)
		}
		key := strings.ToLower(name)
		if seen[key] {
			t.Fatalf("duplicate tool name %q", name)
		}
		seen[key] = true
	}
}

func TestToolsReturnsIndependentCopy(t *testing.T) {
	first := Tools()
	if len(first) == 0 {
		t.Fatal("empty catalog")
	}
	original := first[0].Name
	first[0].Name = "mutated"
	if got := Tools()[0].Name; got != original {
		t.Fatalf("Tools exposed its backing slice: got %q, want %q", got, original)
	}
}
