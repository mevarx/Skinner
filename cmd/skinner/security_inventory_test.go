package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSecurityInventory(t *testing.T) {
	for _, tt := range []struct {
		name, input, verdict string
		findings             int
	}{
		{"drift", "[approved]\nasset-web\nasset-old\n[observed]\nasset-web\nasset-new\n", "blocked", 2},
		{"match", "[approved]\r\nasset-web\r\n[observed]\r\nasset-web\r\n", "pass", 0},
		{"missing section", "[approved]\nasset-web\n", "incomplete", 0},
		{"duplicate", "[approved]\nasset-web\n[observed]\nasset-new\nasset-new\n", "incomplete", 1},
		{"empty", "[approved]\n[observed]\n", "pass", 0},
		{"invalid", "[approved]\nasset-web\n[observed]\nhttps://asset-private.example/\n", "incomplete", 0},
		{"invalid baseline", "[approved]\nhttps://asset-private.example/\n[observed]\nasset-new\n", "incomplete", 0},
		{"oversize", strings.Repeat("asset-hidden\n", 8192), "incomplete", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newRootCommand()
			var out, stderr strings.Builder
			cmd.SetArgs([]string{"security", "inventory"})
			cmd.SetIn(strings.NewReader(tt.input))
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			err := cmd.Execute()
			var report securityReport
			if decodeErr := json.Unmarshal([]byte(out.String()), &report); decodeErr != nil {
				t.Fatalf("expected inventory JSON: %v (%v)", decodeErr, err)
			}
			if (err != nil) != (tt.verdict == "incomplete") || report.Check != "inventory" || report.Verdict != tt.verdict || len(report.Findings) != tt.findings {
				t.Fatalf("unexpected inventory report: %+v (%v)", report, err)
			}
			if strings.Contains(out.String()+stderr.String(), "asset-") {
				t.Fatal("inventory identifiers leaked")
			}
			if tt.name == "drift" && (report.Findings[0].Rule != "missing-asset" || report.Findings[0].Line != 3 || report.Findings[1].Rule != "unapproved-asset" || report.Findings[1].Line != 6) {
				t.Fatal("expected stable rules and line numbers")
			}
		})
	}
}
