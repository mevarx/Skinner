package redteam

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFormatReport(t *testing.T) {
	report := Report{
		Check:    "recon",
		Verdict:  "actionable",
		Reviewed: 4,
		TTPs:     []string{"T1046", "T1190"},
		Findings: []Finding{
			{
				Rule:        "recon-admin-surface",
				Line:        12,
				EndLine:     15,
				Severity:    "high",
				Phase:       "discovery",
				Technique:   "T1190",
				Indicator:   "admin-endpoint",
				Remediation: "Restrict admin surface to trusted management networks.",
			},
			{
				Rule:        "recon-note",
				Severity:    "low",
				Remediation: "Confirm ownership | scope before follow-up.",
			},
		},
		Gaps:  []string{"incomplete capture"},
		Notes: []string{"offline review only"},
	}

	t.Run("json default and explicit", func(t *testing.T) {
		for _, format := range []string{"", "json", "JSON"} {
			data, err := FormatReport(report, format)
			if err != nil {
				t.Fatalf("format %q failed: %v", format, err)
			}
			var decoded Report
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatalf("format %q invalid json: %v (%s)", format, err, data)
			}
			if decoded.Check != "recon" || len(decoded.Findings) != 2 || decoded.Findings[0].Rule != "recon-admin-surface" {
				t.Fatalf("unexpected decoded report for %q: %+v", format, decoded)
			}
		}
	})

	t.Run("markdown table", func(t *testing.T) {
		data, err := FormatReport(report, "md")
		if err != nil {
			t.Fatalf("md format failed: %v", err)
		}
		out := string(data)
		for _, want := range []string{
			"| Rule | Severity | Line | Technique | Remediation |",
			"| recon-admin-surface | high | 12-15 | T1190 | Restrict admin surface to trusted management networks. |",
			`Confirm ownership \| scope before follow-up.`,
			"## Gaps",
			"## Notes",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("markdown missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("sarif v2.1.0", func(t *testing.T) {
		data, err := FormatReport(report, "sarif")
		if err != nil {
			t.Fatalf("sarif format failed: %v", err)
		}
		var doc struct {
			Schema  string `json:"$schema"`
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name  string `json:"name"`
						Rules []struct {
							ID string `json:"id"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID  string `json:"ruleId"`
					Level   string `json:"level"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
							Region struct {
								StartLine int `json:"startLine"`
								EndLine   int `json:"endLine"`
							} `json:"region"`
						} `json:"physicalLocation"`
					} `json:"locations"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("invalid sarif json: %v\n%s", err, data)
		}
		if doc.Version != "2.1.0" || doc.Schema == "" || len(doc.Runs) != 1 {
			t.Fatalf("unexpected sarif envelope: %+v", doc)
		}
		run := doc.Runs[0]
		if run.Tool.Driver.Name == "" || len(run.Tool.Driver.Rules) != 2 || len(run.Results) != 2 {
			t.Fatalf("unexpected sarif run: %+v", run)
		}
		first := run.Results[0]
		if first.RuleID != "recon-admin-surface" || first.Level != "error" || first.Message.Text == "" {
			t.Fatalf("unexpected first sarif result: %+v", first)
		}
		if len(first.Locations) != 1 || first.Locations[0].PhysicalLocation.Region.StartLine != 12 || first.Locations[0].PhysicalLocation.Region.EndLine != 15 {
			t.Fatalf("expected line location on first result, got %+v", first.Locations)
		}
		second := run.Results[1]
		if second.Level != "note" || len(second.Locations) != 0 {
			t.Fatalf("expected note level and omitted locations when line is 0, got %+v", second)
		}
	})

	t.Run("unknown format error", func(t *testing.T) {
		if _, err := FormatReport(report, "xml"); err == nil || !strings.Contains(err.Error(), "unsupported format") {
			t.Fatalf("expected unsupported format error, got %v", err)
		}
	})
}

func TestFormatCodeScan(t *testing.T) {
	report := CodeScanReport{
		Check:    "codescan",
		Verdict:  "actionable",
		Reviewed: 3,
		TTPs:     []string{"T1059"},
		Hits: []CodeHit{
			{
				Path:    "cmd/server.go",
				Line:    42,
				Sink:    "os_exec",
				Sources: []string{"http_param"},
				Score:   1.0,
			},
			{
				Sink:  "crypto",
				Score: 0.35,
			},
		},
		Findings: []Finding{
			{Rule: "codescan-os_exec", Line: 42, Severity: "high", Phase: "execution", Technique: "T1059", Remediation: "check"},
		},
	}

	t.Run("json default", func(t *testing.T) {
		data, err := FormatCodeScan(report, "")
		if err != nil {
			t.Fatalf("json format failed: %v", err)
		}
		var decoded CodeScanReport
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if len(decoded.Hits) != 2 || decoded.Hits[0].Path != "cmd/server.go" {
			t.Fatalf("unexpected decoded codescan: %+v", decoded)
		}
	})

	t.Run("markdown table", func(t *testing.T) {
		data, err := FormatCodeScan(report, "md")
		if err != nil {
			t.Fatalf("md format failed: %v", err)
		}
		out := string(data)
		for _, want := range []string{
			"| Sink | Score | Severity | Path:Line | Technique | Sources | Remediation |",
			"| os_exec | 1.000 | high | cmd/server.go:42 | T1059 | http_param |",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("markdown missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("sarif v2.1.0", func(t *testing.T) {
		data, err := FormatCodeScan(report, "sarif")
		if err != nil {
			t.Fatalf("sarif format failed: %v", err)
		}
		var doc struct {
			Schema  string `json:"$schema"`
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name  string `json:"name"`
						Rules []struct {
							ID string `json:"id"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID  string `json:"ruleId"`
					Level   string `json:"level"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
							Region struct {
								StartLine int `json:"startLine"`
							} `json:"region"`
						} `json:"physicalLocation"`
					} `json:"locations"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("invalid sarif json: %v\n%s", err, data)
		}
		if doc.Version != "2.1.0" || doc.Schema == "" || len(doc.Runs) != 1 {
			t.Fatalf("unexpected sarif envelope: %+v", doc)
		}
		run := doc.Runs[0]
		if run.Tool.Driver.Name == "" || len(run.Results) != 2 {
			t.Fatalf("unexpected sarif run: %+v", run)
		}
		first := run.Results[0]
		if first.RuleID != "codescan-os_exec" || first.Level != "error" || first.Message.Text == "" {
			t.Fatalf("unexpected first result: %+v", first)
		}
		if len(first.Locations) != 1 || first.Locations[0].PhysicalLocation.ArtifactLocation.URI != "cmd/server.go" || first.Locations[0].PhysicalLocation.Region.StartLine != 42 {
			t.Fatalf("unexpected location on first result: %+v", first.Locations)
		}
		second := run.Results[1]
		if second.RuleID != "codescan-crypto" || second.Level != "note" || len(second.Locations) != 0 {
			t.Fatalf("expected omitted locations when path and line are absent, got %+v", second)
		}
	})

	t.Run("unknown format error", func(t *testing.T) {
		if _, err := FormatCodeScan(report, "csv"); err == nil || !strings.Contains(err.Error(), "unsupported format") {
			t.Fatalf("expected unsupported format error, got %v", err)
		}
	})
}
