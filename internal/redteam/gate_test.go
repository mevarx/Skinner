package redteam

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditGateCVSS40VectorAccepted(t *testing.T) {
	record := strings.Join([]string{
		"Title: API export endpoint via path traversal -> arbitrary file read",
		"Scope: in-scope staging API api.lab.local per authorized RoE",
		"Severity: High CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
		"Impact: Allows an attacker to read configuration files outside the export directory.",
		"Proof of concept: Repro curl request with baseline negative control validated.",
		"Prerequisites: low-privilege account, endpoint /export, expected HTTP 200 fixture.",
		"Duplicate: checked prior art and previous report history; first seen here.",
	}, "\n")
	rep := AuditGate(strings.NewReader(record))
	if rep.Verdict != "clear" || len(rep.Findings) != 0 {
		t.Fatalf("expected clear 7/7 gate report with CVSS 4.0 vector, got %+v", rep)
	}
	if score, ok := extractGateScore(rep); !ok || score != 7 {
		t.Fatalf("expected gate score 7/7, got %d (ok=%v) notes=%v", score, ok, rep.Notes)
	}
}

func TestAuditGateFlagsIncompleteAndInvalidCVSSVectors(t *testing.T) {
	cases := []struct {
		name   string
		vector string
	}{
		{"incomplete cvss 4.0", "CVSS:4.0/AV:N/AC:L"},
		{"invalid cvss 4.0 value", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:Q/VA:N/SC:N/SI:N/SA:N"},
		{"incomplete cvss 3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N"},
		{"unknown cvss 3.1 metric", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/ZZ:Y"},
		{"duplicate cvss 4.0 metric", "CVSS:4.0/AV:N/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := "Title: API endpoint via path traversal -> arbitrary file read\n" +
				"Scope: in-scope staging API per authorized RoE\n" +
				"Severity: High " + tc.vector + "\n" +
				"Impact: attacker can read files\n" +
				"PoC: repro curl request with negative control validated\n" +
				"Prerequisites: account, endpoint, expected result\n" +
				"Duplicate: checked prior art and previous reports\n"
			rep := AuditGate(strings.NewReader(record))
			if rep.Verdict != "actionable" {
				t.Fatalf("expected actionable gate report, got %+v", rep)
			}
			if hasRule(rep, "gate-cvss-vector-missing") {
				t.Fatalf("vector is present, must not be reported missing: %+v", rep.Findings)
			}
			var invalid *Finding
			for i := range rep.Findings {
				if rep.Findings[i].Rule == "gate-cvss-vector-invalid" {
					invalid = &rep.Findings[i]
				}
			}
			if invalid == nil {
				t.Fatalf("expected gate-cvss-vector-invalid, got %+v", rep.Findings)
			}
			if invalid.Line != 3 {
				t.Fatalf("expected vector finding anchored to line 3, got %+v", invalid)
			}
			encoded, _ := json.Marshal(rep)
			if strings.Contains(string(encoded), tc.vector) {
				t.Fatalf("gate report echoed raw CVSS vector: %s", encoded)
			}
		})
	}
}

func TestAuditGateCVSSVectorTrailingPunctuation(t *testing.T) {
	record := strings.Join([]string{
		"Title: API export endpoint via path traversal -> arbitrary file read",
		"Scope: in-scope staging API per authorized RoE",
		"Severity: High CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N.",
		"Impact: attacker can read configuration files",
		"PoC: repro curl request with negative control validated",
		"Prerequisites: account, endpoint, expected result",
		"Duplicate: checked prior art and previous reports",
	}, "\n")
	rep := AuditGate(strings.NewReader(record))
	if rep.Verdict != "clear" || len(rep.Findings) != 0 {
		t.Fatalf("expected trailing prose punctuation to be ignored, got %+v", rep)
	}
}
