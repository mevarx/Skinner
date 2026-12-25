package redteam

import (
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// gateCheck is one offline verification question derived from Decepticon's
// seven-question finding gate. It checks for evidence in a finding record; it
// never contacts a target, never judges live program policy, and never treats a
// missing field as proof the finding is false.
type gateCheck struct {
	id          string
	question    string
	technique   string
	remediation string
	patterns    []*regexp.Regexp
}

var gateChecks = []gateCheck{
	{
		id:          "gate-scope",
		question:    "Is the asset or target scope recorded?",
		technique:   "T1595",
		remediation: "Record the in-scope asset, the source of scope (RoE/program brief), and any exclusion that applies. A scope constraint does not refute technical evidence, but it blocks target-facing action.",
		patterns:    []*regexp.Regexp{regexp.MustCompile(`(?i)\b(scope|in[- ]scope|out[- ]of[- ]scope|roe|rules? of engagement|program brief|allowed target|authorized target|asset)\b`)},
	},
	{
		id:          "gate-impact",
		question:    "Is concrete impact stated?",
		technique:   "T1190",
		remediation: "State the attacker action and the concrete harm demonstrated (data read, account action, code execution, funds moved, pivot). Do not upgrade severity from hypothetical impact.",
		patterns:    []*regexp.Regexp{regexp.MustCompile(`(?i)\b(impact|attacker can|allows? an attacker|exfiltrat|takeover|remote code execution|rce|reads? victim|execute|pivot|escalat|compromise)\b`)},
	},
	{
		id:          "gate-proof",
		question:    "Does the PoC prove the claimed impact?",
		technique:   "T1190",
		remediation: "Include a bounded reproduction or PoC that demonstrates the claimed impact, plus a negative/control result where relevant. A vector trigger alone is not impact proof.",
		patterns:    []*regexp.Regexp{regexp.MustCompile(`(?i)\b(poc|proof of concept|repro|reproduction|steps? to reproduce|curl|request|response|baseline|negative control|validated|demonstrated)\b`)},
	},
	{
		id:          "gate-severity-floor",
		question:    "Is severity/eligibility calibrated against policy?",
		technique:   "T1190",
		remediation: "Record severity rationale and the program/policy floor or exclusion source. Eligibility is separate from technical validity; do not rewrite CVSS to force eligibility.",
		patterns:    []*regexp.Regexp{regexp.MustCompile(`(?i)\b(severity|cvss|critical|high|medium|low|informational|out of scope|eligib|severity floor|program policy|won't fix)\b`)},
	},
	{
		id:          "gate-reproducible",
		question:    "Can an operator reproduce it from the record alone?",
		technique:   "T1587.001",
		remediation: "List prerequisites, exact target/endpoint, role/account state, request/command, and expected result so a reviewer can reproduce without your session context.",
		patterns:    []*regexp.Regexp{regexp.MustCompile(`(?i)\b(prereq|precondition|endpoint|parameter|role|account|version|environment|expected|actual|step\s*1|reproduce)\b`)},
	},
	{
		id:          "gate-duplicate",
		question:    "Is duplicate/prior-art evidence recorded?",
		technique:   "T1593",
		remediation: "Compare mechanism, component/version, privilege, and impact against known reports or local history. Missing history means unknown novelty, not uniqueness.",
		patterns:    []*regexp.Regexp{regexp.MustCompile(`(?i)\b(duplicate|prior art|known issue|previous report|regression|novelty|first seen|already reported|dedupe)\b`)},
	},
	{
		id:          "gate-title",
		question:    "Does the title state supported impact?",
		technique:   "T1190",
		remediation: "Use a title in the form: component/vuln class via mechanism -> supported impact. Do not invent impact to strengthen wording.",
		patterns: []*regexp.Regexp{
			regexp.MustCompile(`(?im)^\s*#?\s*(?:title|summary)\s*[:\-–—]`),
			regexp.MustCompile(`(?m)^#\s+.*(?:->|→|via|takeover|bypass|rce|read|execute|leak|disclosure)`),
		},
	},
}

var (
	reChainClaim     = regexp.MustCompile(`(?i)\b(chain|chained|attack chain|combined impact|pivot)\b`)
	reChainLink      = regexp.MustCompile(`(?i)\b(step\s*\d|link|transition|precondition|prereq|then)\b`)
	reSeverityStack  = regexp.MustCompile(`(?i)\b(stack(ed|ing)?\s+(cvss|severity|scores?)|add(ed|ing)?\s+(cvss|severity|scores?))\b`)
	reSecretInReport = regexp.MustCompile(`(?i)\b(password|api[_ -]?key|secret|token|session|cookie|authorization)\s*[:=]\s*(\S{6,})`)
	reCVSSVector     = regexp.MustCompile(`(?i)\bCVSS:(?:3\.[01]|4\.0)/[A-Za-z0-9:._/-]+`)
	reSeverityClaim  = regexp.MustCompile(`(?i)\b(?:severity\s*[:=]|critical|high severity|medium severity|low severity|informational)`)
	reTitleLine      = regexp.MustCompile(`(?im)^\s*#?\s*(?:title|summary)\s*[:\-–—]\s*(.+)$`)
	reTitleImpact    = regexp.MustCompile(`(?i)\b(via|->|→|impact|takeover|bypass|read|write|execute|rce|disclosure|escalat|exfiltrat|leak|access|compromise|denial)\b`)
)

// AuditGate reviews a finding record offline against the seven-question gate
// derived from Decepticon's verifier methodology. It reports missing evidence as
// findings; it does not declare a live target in scope, does not contact
// services, and does not confirm duplicates. The record is treated as data and
// never executed.
func AuditGate(in io.Reader) Report {
	report := Report{Check: "gate", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}

	lower := strings.ToLower(raw)
	report.Reviewed = numberLines(raw)
	if !looksLikeFindingRecord(lower) {
		report.Gaps = []string{"evidence does not look like a finding record; supply a finding/report with title, impact, reproduction, and severity fields"}
		finalizeVerdict(&report)
		return report
	}

	present := 0
	for _, check := range gateChecks {
		if firstPatternLine(raw, check.patterns) > 0 {
			present++
			continue
		}
		report.Findings = append(report.Findings, Finding{
			Rule:        check.id,
			Severity:    "medium",
			Phase:       "impact",
			Technique:   check.technique,
			Indicator:   check.question,
			Remediation: check.remediation,
		})
	}

	// Chain claims need explicit links/preconditions; otherwise the report is a
	// fantasy chain (Decepticon attack_chaining anti-pattern).
	if chainLine := firstPatternLine(raw, []*regexp.Regexp{reChainClaim}); chainLine > 0 && !reChainLink.MatchString(raw) {
		report.Findings = append(report.Findings, Finding{
			Rule:        "gate-chain-unproven",
			Line:        chainLine,
			Severity:    "medium",
			Phase:       "impact",
			Technique:   "T1190",
			Indicator:   "chain claim without linked steps/preconditions",
			Remediation: "Document each chain step, the transition evidence, prerequisites, and a negative/control result. Do not score untested transitions as proven impact.",
		})
	}
	if stackLine := firstPatternLine(raw, []*regexp.Regexp{reSeverityStack}); stackLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule:        "gate-severity-stacked",
			Line:        stackLine,
			Severity:    "medium",
			Phase:       "impact",
			Technique:   "T1190",
			Indicator:   "severity stacking language",
			Remediation: "Score the final impact state, not the sum of component scores. Adjust complexity upward for each extra step and document minimum starting privilege.",
		})
	}
	if secretLine := firstSecretLine(raw); secretLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule:        "gate-secret-value",
			Line:        secretLine,
			Severity:    "high",
			Phase:       "credential-access",
			Technique:   "T1552.001",
			Indicator:   "possible secret value embedded in finding record",
			Remediation: "Remove the secret value from the record. Keep the secret class, location, and rotation/containment action; reports must not become a second leak.",
		})
	}
	vectors := findCVSSVectors(raw)
	if reSeverityClaim.MatchString(raw) && len(vectors) == 0 {
		report.Findings = append(report.Findings, Finding{
			Rule:        "gate-cvss-vector-missing",
			Line:        firstPatternLine(raw, []*regexp.Regexp{reSeverityClaim}),
			Severity:    "low",
			Phase:       "impact",
			Technique:   "T1190",
			Indicator:   "severity claimed without a full CVSS vector",
			Remediation: "Include the full CVSS 3.1/4.0 vector and justify each metric from demonstrated evidence, not default assumptions.",
		})
	}
	for _, vector := range vectors {
		reason := validateCVSSVector(vector.text)
		if reason == "" {
			continue
		}
		report.Findings = append(report.Findings, Finding{
			Rule:        "gate-cvss-vector-invalid",
			Line:        vector.line,
			Severity:    "low",
			Phase:       "impact",
			Technique:   "T1190",
			Indicator:   "CVSS vector is incomplete or invalid: " + reason,
			Remediation: "Supply every required base metric for the claimed CVSS version (3.1: AV/AC/PR/UI/S/C/I/A; 4.0: AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA) with values from the specification.",
		})
	}
	if m := reTitleLine.FindStringSubmatch(raw); m != nil {
		if title := strings.TrimSpace(m[1]); title != "" && !reTitleImpact.MatchString(title) {
			report.Findings = append(report.Findings, Finding{
				Rule:        "gate-title-weak",
				Line:        firstPatternLine(raw, []*regexp.Regexp{reTitleLine}),
				Severity:    "low",
				Phase:       "impact",
				Technique:   "T1190",
				Indicator:   "title does not state a supported impact",
				Remediation: "Rewrite the title as component/vuln class via mechanism -> supported impact. Do not invent impact to strengthen the wording.",
			})
		}
	}

	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].Severity != report.Findings[j].Severity {
			return severityRank[report.Findings[i].Severity] > severityRank[report.Findings[j].Severity]
		}
		return report.Findings[i].Rule < report.Findings[j].Rule
	})
	report.Notes = append(report.Notes,
		"seven-question gate derived from Decepticon verifier methodology; offline evidence-presence check only",
		"missing scope/duplicate/eligibility evidence is a review finding, not proof the finding is false",
	)
	report.TTPs = collectTTPs(report.Findings)
	if len(report.Findings) == 0 {
		report.Notes = append(report.Notes, "record contains evidence markers for all seven gate questions")
	}
	finalizeVerdict(&report)
	report.Notes = append(report.Notes, "questions_satisfied="+strconv.Itoa(present)+"/7")
	return report
}

func looksLikeFindingRecord(lower string) bool {
	hits := 0
	for _, marker := range []string{"title", "summary", "impact", "severity", "cvss", "repro", "proof", "poc", "finding", "vuln", "steps", "affected", "remediation"} {
		if strings.Contains(lower, marker) {
			hits++
		}
	}
	return hits >= 2
}

func firstPatternLine(raw string, patterns []*regexp.Regexp) int {
	for idx, line := range strings.Split(raw, "\n") {
		for _, p := range patterns {
			if p.MatchString(line) {
				return idx + 1
			}
		}
	}
	return 0
}

// firstSecretLine reports the first line that looks like an embedded secret
// value. Placeholders on that same line (redacted, example, ${...}) suppress
// only that line: a real leak elsewhere in the record still fires.
func firstSecretLine(raw string) int {
	for idx, line := range strings.Split(raw, "\n") {
		if m := reSecretInReport.FindStringSubmatch(line); m != nil && !isPlaceholder(m[2]) {
			return idx + 1
		}
	}
	return 0
}

type cvssVectorMatch struct {
	text string
	line int
}

var (
	cvss3Base = map[string]string{
		"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR",
		"S": "UC", "C": "HLN", "I": "HLN", "A": "HLN",
	}
	cvss4Base = map[string]string{
		"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
		"VC": "HLN", "VI": "HLN", "VA": "HLN",
		"SC": "HLN", "SI": "HLN", "SA": "HLN",
	}
	cvss3Order    = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	cvss4Order    = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
	cvss3Optional = map[string]bool{
		"E": true, "RL": true, "RC": true, "CR": true, "IR": true, "AR": true,
		"MAV": true, "MAC": true, "MPR": true, "MUI": true, "MS": true,
		"MC": true, "MI": true, "MA": true,
	}
	cvss4Optional = map[string]bool{
		"E": true, "CR": true, "IR": true, "AR": true,
		"MAV": true, "MAC": true, "MAT": true, "MPR": true, "MUI": true,
		"MVC": true, "MVI": true, "MVA": true, "MSC": true, "MSI": true, "MSA": true,
		"S": true, "P": true, "U": true, "V": true,
	}
)

// findCVSSVectors returns each distinct CVSS vector in the record with the
// line it starts on. Trailing prose punctuation is trimmed so a sentence ending
// after the vector is still parsed as the vector itself.
func findCVSSVectors(raw string) []cvssVectorMatch {
	locs := reCVSSVector.FindAllStringIndex(raw, -1)
	if len(locs) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(locs))
	out := make([]cvssVectorMatch, 0, len(locs))
	for _, loc := range locs {
		text := strings.TrimRight(raw[loc[0]:loc[1]], ".,;")
		if text == "" || seen[text] {
			continue
		}
		seen[text] = true
		out = append(out, cvssVectorMatch{
			text: text,
			line: strings.Count(raw[:loc[0]], "\n") + 1,
		})
	}
	return out
}

// validateCVSSVector checks that a CVSS 3.0/3.1/4.0 vector has every required
// base metric and that each base metric uses an allowed value. Optional
// metrics are accepted when they are syntactically valid and known for the
// version. It returns an empty string when the vector is complete.
func validateCVSSVector(vector string) string {
	parts := strings.Split(strings.TrimRight(strings.TrimSpace(vector), ".,;"), "/")
	version := strings.ToUpper(parts[0])
	var order []string
	var base map[string]string
	var optional map[string]bool
	switch version {
	case "CVSS:3.0", "CVSS:3.1":
		order, base, optional = cvss3Order, cvss3Base, cvss3Optional
	case "CVSS:4.0":
		order, base, optional = cvss4Order, cvss4Base, cvss4Optional
	default:
		return "unsupported CVSS version prefix"
	}
	seen := make(map[string]bool, len(parts)-1)
	for _, token := range parts[1:] {
		if token == "" {
			return "empty metric token"
		}
		key, value, ok := strings.Cut(token, ":")
		if !ok || key == "" || value == "" {
			return "malformed metric token"
		}
		key = strings.ToUpper(key)
		value = strings.ToUpper(value)
		if len(value) != 1 || !isASCIIAlphaNum(value[0]) || !validCVSSKey(key) {
			return "malformed metric token"
		}
		if seen[key] {
			return "duplicate metric " + key
		}
		seen[key] = true
		if allowed, isBase := base[key]; isBase {
			if !strings.ContainsRune(allowed, rune(value[0])) {
				return "invalid value for metric " + key
			}
			continue
		}
		if !optional[key] {
			return "unknown metric " + key
		}
	}
	missing := make([]string, 0, len(order))
	for _, key := range order {
		if !seen[key] {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		return "missing base metrics: " + strings.Join(missing, ", ")
	}
	return ""
}

func validCVSSKey(key string) bool {
	if len(key) < 1 || len(key) > 3 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 'A' || key[i] > 'Z' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}
