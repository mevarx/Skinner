package redteam

import (
	"strings"
	"testing"
)

func TestPlanMapsEveryAnalyzerTechnique(t *testing.T) {
	techniques := []string{
		"T1003", "T1003.001", "T1003.002", "T1005", "T1016", "T1021", "T1027",
		"T1041", "T1056.003", "T1059", "T1059.001", "T1059.007", "T1068",
		"T1070.004", "T1071", "T1071.001", "T1078", "T1083", "T1087.002",
		"T1090", "T1105", "T1110", "T1110.003", "T1134", "T1134.001", "T1187",
		"T1190", "T1195.002", "T1204.002", "T1485", "T1505.003", "T1528",
		"T1539", "T1543.003", "T1552", "T1552.001", "T1552.004", "T1552.005",
		"T1555.004", "T1557", "T1558", "T1558.003", "T1558.004", "T1565",
		"T1566", "T1567", "T1587.001", "T1592.002", "T1593", "T1595",
		"T1595.002", "T1600", "T1610", "T1611", "T1649",
	}
	rep := Plan(strings.NewReader(strings.Join(techniques, " ")))
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable plan, got %+v", rep)
	}
	if len(rep.Findings) != len(techniques) {
		t.Fatalf("expected %d plan steps, got %d", len(techniques), len(rep.Findings))
	}
	for _, finding := range rep.Findings {
		if finding.Phase == "unmapped" {
			t.Fatalf("technique %s is missing from ttpCatalog: %+v", finding.Technique, finding)
		}
		if finding.Rule == "" || finding.Remediation == "" {
			t.Fatalf("incomplete plan step: %+v", finding)
		}
		if finding.Role == "" {
			t.Fatalf("technique %s has no owning role: %+v", finding.Technique, finding)
		}
		if _, ok := Lookup(finding.Role); !ok {
			t.Fatalf("technique %s routed to unknown role %q", finding.Technique, finding.Role)
		}
	}
	known := make(map[string]string, len(techniques))
	for _, technique := range techniques {
		known[technique] = ttpCatalog[technique].phase
	}
	for _, finding := range rep.Findings {
		if known[finding.Technique] != finding.Phase {
			t.Fatalf("plan phase for %s = %q, catalog has %q", finding.Technique, finding.Phase, known[finding.Technique])
		}
	}
	roles := make(map[string]string, len(rep.Findings))
	for _, finding := range rep.Findings {
		roles[finding.Technique] = finding.Role
	}
	for technique, want := range map[string]string{
		"T1611": "surface", "T1566": "phishing", "T1056.003": "phishing",
		"T1027": "kit", "T1105": "arsenal", "T1070.004": "opsec",
		"T1485": "opsec", "T1565": "verifier", "T1595.002": "recon",
		"T1003": "creds", "T1071": "detection", "T1610": "surface",
	} {
		if roles[technique] != want {
			t.Fatalf("technique %s routed to %q, want %q", technique, roles[technique], want)
		}
	}
}
