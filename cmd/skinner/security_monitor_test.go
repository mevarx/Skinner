package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSecurityMonitor(t *testing.T) {
	const a = "{\"type\":\"tool_result\",\"tool\":\"PRIVATE_A\",\"text\":\"PRIVATE_VALUE\"}\n"
	const b = "{\"type\":\"tool_result\",\"tool\":\"PRIVATE_B\"}\n"
	for _, tc := range []struct {
		name, input, verdict string
		reviewed, line       int
		flags                []string
	}{
		{"below repeat", strings.Repeat(a, 19), "pass", 19, 0, nil},
		{"repeat", strings.Repeat(a, 20), "blocked", 20, 20, nil},
		{"below volume", strings.Repeat(a+b, 19) + a, "pass", 39, 0, nil},
		{"volume", strings.Repeat(a+b, 20), "blocked", 40, 40, nil},
		{"custom repeat", a + b + b, "blocked", 3, 3, []string{"--same-tool-limit=2"}},
		{"custom volume", a + b, "blocked", 2, 2, []string{"--total-tool-limit=2"}},
		{"bad limit", a, "incomplete", 0, 0, []string{"--same-tool-limit=0"}},
		{"empty", "", "incomplete", 0, 0, nil},
		{"bad event", a + "PRIVATE_INVALID\n", "incomplete", 1, 0, nil},
		{"oversize", strings.Repeat("x", 256*1024+1), "incomplete", 0, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRootCommand()
			var out, stderr strings.Builder
			cmd.SetArgs(append([]string{"security", "monitor"}, tc.flags...))
			cmd.SetIn(strings.NewReader(tc.input))
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			err := cmd.Execute()
			var report securityReport
			if (err != nil) != (tc.verdict == "incomplete") || json.Unmarshal([]byte(out.String()), &report) != nil || report.Check != "monitor" || report.Verdict != tc.verdict || report.Reviewed != tc.reviewed || strings.Contains(out.String()+stderr.String(), "PRIVATE") {
				t.Fatalf("unexpected monitor result: %v, %s", err, out.String())
			}
			if tc.line != 0 && (len(report.Findings) != 1 || report.Findings[0].Line != tc.line) {
				t.Fatalf("unexpected findings: %+v", report.Findings)
			}
		})
	}
}
