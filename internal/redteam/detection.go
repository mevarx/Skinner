package redteam

import (
	"io"
	"regexp"
	"sort"
	"strings"
)

var (
	reSigmaUUID       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reAttackTechnique = regexp.MustCompile(`^attack\.(t[0-9]{4}(?:\.[0-9]{3})?)$`)
	reYaraRuleHeader  = regexp.MustCompile(`^(?:private\s+|global\s+)*rule\s+[A-Za-z_][A-Za-z0-9_]*`)
	reAnyTechnique    = regexp.MustCompile(`(?i)\bT[0-9]{4}(?:\.[0-9]{3})?\b`)
)

var validSigmaStatus = map[string]bool{
	"stable": true, "test": true, "experimental": true, "deprecated": true, "unsupported": true,
}

var validSigmaLevel = map[string]bool{
	"informational": true, "low": true, "medium": true, "high": true, "critical": true,
}

var validAttackTactics = map[string]bool{
	"attack.reconnaissance": true, "attack.resource-development": true,
	"attack.initial-access": true, "attack.execution": true,
	"attack.persistence": true, "attack.privilege-escalation": true,
	"attack.defense-evasion": true, "attack.credential-access": true,
	"attack.discovery": true, "attack.lateral-movement": true,
	"attack.collection": true, "attack.command-and-control": true,
	"attack.exfiltration": true, "attack.impact": true,
}

// LintSigma audits a Sigma rule offline for structural defects and detection
// blind spots, and reports the ATT&CK techniques it covers. Red-team reading:
// every finding is either something that will never fire or something easy to
// slip past.
func LintSigma(in io.Reader) Report {
	report := Report{Check: "sigma", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}

	topKeys := make(map[string]string)
	topLines := make(map[string]int)
	var tags []string
	var tagLines []int
	inDetection := false
	hasCondition := false
	inTags := false

	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		report.Reviewed++

		isIndented := strings.HasPrefix(rawLine, " ") || strings.HasPrefix(rawLine, "\t")
		if !isIndented {
			inDetection = false
			inTags = false
			key, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			key = strings.TrimSpace(key)
			val = strings.Trim(strings.TrimSpace(val), `"'`)
			topKeys[key] = val
			topLines[key] = lineNum
			switch key {
			case "detection":
				inDetection = true
			case "tags":
				inTags = true
			}
			continue
		}

		if inDetection && strings.HasPrefix(trimmed, "condition:") {
			hasCondition = true
		}
		if inTags && strings.HasPrefix(trimmed, "-") {
			tag := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), `"'`)
			if tag != "" {
				tags = append(tags, strings.ToLower(tag))
				tagLines = append(tagLines, lineNum)
			}
		}
	}

	var techniques []string
	for i, tag := range tags {
		match := reAttackTechnique.FindStringSubmatch(tag)
		switch {
		case match != nil:
			techniques = append(techniques, strings.ToUpper(match[1]))
		case strings.HasPrefix(tag, "attack.") && !validAttackTactics[tag]:
			report.Findings = append(report.Findings, Finding{
				Rule: "sigma-invalid-attack-tag", Line: tagLines[i], Severity: "low",
				Phase: "detection", Technique: "",
				Remediation: "Use standard ATT&CK tags (e.g. attack.execution or attack.t1059.001) so coverage is measurable.",
			})
		}
	}

	if topKeys["title"] == "" {
		report.Findings = append(report.Findings, Finding{Rule: "sigma-missing-title", Severity: "medium", Phase: "detection",
			Remediation: "Add a concise title; untitled rules are skipped in review and coverage reports."})
	}
	if id, ok := topKeys["id"]; !ok || !reSigmaUUID.MatchString(id) {
		report.Findings = append(report.Findings, Finding{Rule: "sigma-invalid-id", Line: topLines["id"], Severity: "low", Phase: "detection",
			Remediation: "Set a stable UUID so deduplication and coverage tracking work across rule packs."})
	}
	if status, ok := topKeys["status"]; !ok || !validSigmaStatus[strings.ToLower(status)] {
		report.Findings = append(report.Findings, Finding{Rule: "sigma-invalid-status", Line: topLines["status"], Severity: "low", Phase: "detection",
			Remediation: "Use a known status (stable, test, experimental, deprecated, unsupported) so the rule is deployed deliberately."})
	}
	if _, ok := topKeys["logsource"]; !ok {
		report.Findings = append(report.Findings, Finding{Rule: "sigma-missing-logsource", Severity: "high", Phase: "detection",
			Remediation: "A rule with no logsource may never be translated to a query; define category, product, or service."})
	}
	if _, ok := topKeys["detection"]; !ok || !hasCondition {
		report.Findings = append(report.Findings, Finding{Rule: "sigma-missing-detection-condition", Line: topLines["detection"], Severity: "high", Phase: "detection",
			Remediation: "Define at least one selection and a condition; without it the rule cannot fire and covers nothing."})
	}
	level := strings.ToLower(topKeys["level"])
	if !validSigmaLevel[level] {
		report.Findings = append(report.Findings, Finding{Rule: "sigma-invalid-level", Line: topLines["level"], Severity: "medium", Phase: "detection",
			Remediation: "Set a valid level so alert triage and coverage weighting are meaningful."})
	}
	if (level == "high" || level == "critical") && topKeys["falsepositives"] == "" {
		if _, ok := topKeys["falsepositives"]; !ok {
			report.Findings = append(report.Findings, Finding{Rule: "sigma-missing-falsepositives", Severity: "low", Phase: "detection",
				Remediation: "Document benign triggers; a noisy high-severity rule is easy to bury or mute."})
		}
	}
	if len(techniques) == 0 {
		report.Findings = append(report.Findings, Finding{Rule: "sigma-unmapped-technique", Severity: "medium", Phase: "detection",
			Remediation: "Tag the rule with ATT&CK techniques; without a mapping the behavior is an invisible coverage gap."})
	}

	sort.Strings(techniques)
	report.TTPs = dedupeSorted(techniques)
	finalizeVerdict(&report)
	return report
}

// LintYARA audits a YARA rule offline for structure, metadata hygiene, broad
// conditions, and ATT&CK coverage. Broad conditions are reported as detection
// noise an operator can hide inside.
func LintYARA(in io.Reader) Report {
	report := Report{Check: "yara", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}

	hasRule := false
	hasMeta := false
	hasAuthor := false
	hasDesc := false
	hasCondition := false
	braceBalance := 0
	section := ""

	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		report.Reviewed++

		if reYaraRuleHeader.MatchString(trimmed) {
			hasRule = true
		}
		braceBalance += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")

		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "meta:"):
			hasMeta = true
			section = "meta"
		case strings.HasPrefix(lower, "strings:"):
			section = "strings"
		case strings.HasPrefix(lower, "condition:"):
			hasCondition = true
			section = "condition"
		}

		if section == "meta" && strings.Contains(lower, "=") {
			if strings.Contains(lower, "author") {
				hasAuthor = true
			}
			if strings.Contains(lower, "description") {
				hasDesc = true
			}
		}
		if section == "condition" && strings.Contains(lower, "any of them") {
			report.Findings = append(report.Findings, Finding{
				Rule: "yara-broad-condition", Line: lineNum, Severity: "low", Phase: "detection",
				Remediation: "'any of them' fires on any single string; tighten with counts, offsets, or file-size bounds so benign samples do not drown the signal.",
			})
		}
	}

	if !hasRule || braceBalance != 0 {
		report.Gaps = append(report.Gaps, "expected a valid YARA rule declaration with balanced braces")
	} else {
		if !hasMeta || !hasAuthor || !hasDesc {
			report.Findings = append(report.Findings, Finding{Rule: "yara-incomplete-meta", Severity: "low", Phase: "detection",
				Remediation: "Add author and description so the rule can be reviewed, aged out, and attributed."})
		}
		if !hasCondition {
			report.Findings = append(report.Findings, Finding{Rule: "yara-missing-condition", Severity: "high", Phase: "detection",
				Remediation: "Add a condition section; an unconditional rule matches nothing and covers no technique."})
		}
	}

	report.TTPs = dedupeSorted(scanTechniques(raw))
	if len(report.TTPs) == 0 && len(report.Gaps) == 0 {
		report.Findings = append(report.Findings, Finding{Rule: "yara-unmapped-technique", Severity: "medium", Phase: "detection",
			Remediation: "Record the ATT&CK technique in meta (for example technique = \"T1059.001\") so signature coverage is visible."})
	}

	finalizeVerdict(&report)
	return report
}

func scanTechniques(raw string) []string {
	var out []string
	for _, match := range reAnyTechnique.FindAllString(raw, -1) {
		out = append(out, strings.ToUpper(match))
	}
	sort.Strings(out)
	return out
}

func dedupeSorted(sorted []string) []string {
	if len(sorted) == 0 {
		return nil
	}
	out := sorted[:1]
	for _, item := range sorted[1:] {
		if item != out[len(out)-1] {
			out = append(out, item)
		}
	}
	return out
}
