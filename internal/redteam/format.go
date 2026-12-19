package redteam

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

const sarifSchemaV210 = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool     `json:"tool"`
	Results    []sarifResult `json:"results"`
	Properties *sarifRunProp `json:"properties,omitempty"`
}

type sarifRunProp struct {
	Check    string `json:"check,omitempty"`
	Verdict  string `json:"verdict,omitempty"`
	Reviewed int    `json:"reviewed,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	ShortDescription *sarifMessage   `json:"shortDescription,omitempty"`
	Properties       *sarifRuleProps `json:"properties,omitempty"`
}

type sarifRuleProps struct {
	Technique string `json:"technique,omitempty"`
	Phase     string `json:"phase,omitempty"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Locations  []sarifLocation   `json:"locations,omitempty"`
	Properties *sarifResultProps `json:"properties,omitempty"`
}

type sarifResultProps struct {
	Severity  string   `json:"severity,omitempty"`
	Phase     string   `json:"phase,omitempty"`
	Technique string   `json:"technique,omitempty"`
	Score     *float64 `json:"score,omitempty"`
	Sources   []string `json:"sources,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation *sarifArtifactLocation `json:"artifactLocation,omitempty"`
	Region           *sarifRegion           `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine,omitempty"`
}

// FormatReport renders a Report as indented JSON ("json", default), a concise
// Markdown table ("md"), or SARIF v2.1.0 ("sarif").
func FormatReport(report Report, format string) ([]byte, error) {
	mode, err := normalizeOutputFormat(format)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "json":
		return marshalIndentedJSON(report)
	case "md":
		return []byte(formatReportMarkdown(report)), nil
	case "sarif":
		return marshalIndentedJSON(buildReportSARIF(report))
	default:
		return nil, fmt.Errorf("unsupported format %q: choose json, md, or sarif", format)
	}
}

// FormatCodeScan renders a CodeScanReport as indented JSON ("json", default),
// a concise Markdown table ("md"), or SARIF v2.1.0 ("sarif").
func FormatCodeScan(report CodeScanReport, format string) ([]byte, error) {
	mode, err := normalizeOutputFormat(format)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "json":
		return marshalIndentedJSON(report)
	case "md":
		return []byte(formatCodeScanMarkdown(report)), nil
	case "sarif":
		return marshalIndentedJSON(buildCodeScanSARIF(report))
	default:
		return nil, fmt.Errorf("unsupported format %q: choose json, md, or sarif", format)
	}
}

func normalizeOutputFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		return "json", nil
	case "md":
		return "md", nil
	case "sarif":
		return "sarif", nil
	default:
		return "", fmt.Errorf("unsupported format %q: choose json, md, or sarif", format)
	}
}

func marshalIndentedJSON(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func formatReportMarkdown(report Report) string {
	var b strings.Builder
	title := strings.TrimSpace(report.Check)
	if title == "" {
		title = "report"
	}
	fmt.Fprintf(&b, "# Skinner redteam: %s\n\n", escapeMarkdownCell(title))
	fmt.Fprintf(&b, "Verdict: **%s** | Reviewed: %d", report.Verdict, report.Reviewed)
	if len(report.TTPs) > 0 {
		fmt.Fprintf(&b, " | TTPs: %s", strings.Join(report.TTPs, ", "))
	}
	b.WriteString("\n\n")

	if len(report.Findings) == 0 {
		b.WriteString("No findings.\n")
	} else {
		b.WriteString("| Rule | Severity | Line | Technique | Remediation |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, f := range report.Findings {
			sev := valueOrDash(f.Severity)
			line := formatLineRange(f.Line, f.EndLine)
			tech := valueOrDash(f.Technique)
			rem := valueOrDash(f.Remediation)
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				escapeMarkdownCell(f.Rule),
				escapeMarkdownCell(sev),
				line,
				escapeMarkdownCell(tech),
				escapeMarkdownCell(rem),
			)
		}
	}
	writeMarkdownSection(&b, "Gaps", report.Gaps)
	writeMarkdownSection(&b, "Notes", report.Notes)
	return b.String()
}

func formatCodeScanMarkdown(report CodeScanReport) string {
	var b strings.Builder
	title := strings.TrimSpace(report.Check)
	if title == "" {
		title = "codescan"
	}
	fmt.Fprintf(&b, "# Skinner redteam: %s\n\n", escapeMarkdownCell(title))
	fmt.Fprintf(&b, "Verdict: **%s** | Reviewed: %d | Hits: %d", report.Verdict, report.Reviewed, len(report.Hits))
	if len(report.TTPs) > 0 {
		fmt.Fprintf(&b, " | TTPs: %s", strings.Join(report.TTPs, ", "))
	}
	b.WriteString("\n\n")

	if len(report.Hits) == 0 {
		b.WriteString("No hits.\n")
	} else {
		b.WriteString("| Sink | Score | Severity | Path:Line | Technique | Sources | Remediation |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, hit := range report.Hits {
			pattern := codeSinkByKey(hit.Sink)
			loc := filepath.ToSlash(hit.Path)
			if loc == "" {
				loc = "-"
			}
			if hit.Line > 0 {
				loc = loc + ":" + itoa(hit.Line)
			}
			sources := "-"
			if len(hit.Sources) > 0 {
				sources = strings.Join(hit.Sources, ", ")
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				escapeMarkdownCell(hit.Sink),
				formatScore(hit.Score),
				codeSeverity(hit.Score),
				escapeMarkdownCell(loc),
				escapeMarkdownCell(valueOrDash(pattern.technique)),
				escapeMarkdownCell(sources),
				escapeMarkdownCell(valueOrDash(pattern.remediation)),
			)
		}
	}
	writeMarkdownSection(&b, "Gaps", report.Gaps)
	writeMarkdownSection(&b, "Notes", report.Notes)
	return b.String()
}

func buildReportSARIF(report Report) sarifLog {
	seenRules := make(map[string]bool)
	var rules []sarifRule
	results := make([]sarifResult, 0, len(report.Findings))

	artifactURI := strings.TrimSpace(report.Check)
	if artifactURI == "" {
		artifactURI = "evidence"
	}

	for _, f := range report.Findings {
		if !seenRules[f.Rule] {
			seenRules[f.Rule] = true
			rule := sarifRule{ID: f.Rule}
			if f.Remediation != "" {
				rule.ShortDescription = &sarifMessage{Text: f.Remediation}
			}
			if f.Technique != "" || f.Phase != "" {
				rule.Properties = &sarifRuleProps{Technique: f.Technique, Phase: f.Phase}
			}
			rules = append(rules, rule)
		}

		msgText := f.Remediation
		if msgText == "" {
			msgText = f.Rule
		}
		if f.Technique != "" {
			msgText = f.Rule + " (" + f.Technique + "): " + msgText
		} else {
			msgText = f.Rule + ": " + msgText
		}

		res := sarifResult{
			RuleID:  f.Rule,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: msgText},
		}
		if f.Line > 0 {
			region := &sarifRegion{StartLine: f.Line}
			if f.EndLine > f.Line {
				region.EndLine = f.EndLine
			}
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: &sarifArtifactLocation{URI: artifactURI},
					Region:           region,
				},
			}}
		}
		if f.Severity != "" || f.Phase != "" || f.Technique != "" {
			res.Properties = &sarifResultProps{
				Severity:  f.Severity,
				Phase:     f.Phase,
				Technique: f.Technique,
			}
		}
		results = append(results, res)
	}

	return sarifLog{
		Schema:  sarifSchemaV210,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "skinner-redteam", Rules: rules}},
			Results: results,
			Properties: &sarifRunProp{
				Check:    report.Check,
				Verdict:  report.Verdict,
				Reviewed: report.Reviewed,
			},
		}},
	}
}

func buildCodeScanSARIF(report CodeScanReport) sarifLog {
	seenRules := make(map[string]bool)
	var rules []sarifRule
	results := make([]sarifResult, 0, len(report.Hits))

	for _, hit := range report.Hits {
		ruleID := "codescan-" + hit.Sink
		pattern := codeSinkByKey(hit.Sink)
		if !seenRules[ruleID] {
			seenRules[ruleID] = true
			rule := sarifRule{
				ID:               ruleID,
				ShortDescription: &sarifMessage{Text: pattern.remediation},
			}
			if pattern.technique != "" || pattern.phase != "" {
				rule.Properties = &sarifRuleProps{Technique: pattern.technique, Phase: pattern.phase}
			}
			rules = append(rules, rule)
		}

		sev := codeSeverity(hit.Score)
		score := hit.Score
		meta := "score=" + formatScore(hit.Score)
		if len(hit.Sources) > 0 {
			meta += ", sources=" + strings.Join(hit.Sources, ",")
		}
		res := sarifResult{
			RuleID:  ruleID,
			Level:   sarifLevel(sev),
			Message: sarifMessage{Text: ruleID + " (" + meta + "): " + pattern.remediation},
			Properties: &sarifResultProps{
				Severity:  sev,
				Phase:     pattern.phase,
				Technique: pattern.technique,
				Score:     &score,
				Sources:   hit.Sources,
			},
		}
		path := filepath.ToSlash(strings.TrimSpace(hit.Path))
		if path != "" || hit.Line > 0 {
			phys := sarifPhysicalLocation{}
			if path != "" {
				phys.ArtifactLocation = &sarifArtifactLocation{URI: path}
			}
			if hit.Line > 0 {
				phys.Region = &sarifRegion{StartLine: hit.Line}
			}
			res.Locations = []sarifLocation{{PhysicalLocation: phys}}
		}
		results = append(results, res)
	}

	return sarifLog{
		Schema:  sarifSchemaV210,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "skinner-redteam", Rules: rules}},
			Results: results,
			Properties: &sarifRunProp{
				Check:    report.Check,
				Verdict:  report.Verdict,
				Reviewed: report.Reviewed,
			},
		}},
	}
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high", "error":
		return "error"
	case "medium", "warning", "warn":
		return "warning"
	default:
		return "note"
	}
}

func writeMarkdownSection(b *strings.Builder, heading string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## %s\n\n", heading)
	for _, item := range items {
		fmt.Fprintf(b, "- %s\n", strings.ReplaceAll(strings.TrimSpace(item), "\n", " "))
	}
}

func formatLineRange(start, end int) string {
	if start <= 0 {
		return "-"
	}
	if end > start {
		return itoa(start) + "-" + itoa(end)
	}
	return itoa(start)
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
