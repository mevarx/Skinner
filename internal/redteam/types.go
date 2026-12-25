// Package redteam implements offline offensive-security analysis for the
// Skinner harness: passive attack-surface recon, offensive configuration
// audits, detection-coverage linting, phishing-artifact triage, OPSEC review,
// engagement planning, and a roster of red-team agents. Every analyzer is deterministic, bounded, runs
// with no network access, and never echoes captured secrets.
package redteam

import (
	"errors"
	"io"
	"sort"
	"strings"
)

// MaxEvidenceBytes bounds stdin/tool evidence so offline checks stay fast and
// memory-safe.
const MaxEvidenceBytes = 256 << 10

// Finding is one offensive observation. Remediation carries the next operator
// action. Indicator is a fixed, non-secret token; a finding never echoes a
// captured value, a credential, or a command line.
type Finding struct {
	Rule        string `json:"rule"`
	Line        int    `json:"line,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	Count       int    `json:"count,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Phase       string `json:"phase,omitempty"`
	Role        string `json:"role,omitempty"`
	Technique   string `json:"technique,omitempty"`
	Indicator   string `json:"indicator,omitempty"`
	Remediation string `json:"remediation"`
}

// Incident is one correlated entity timeline: the rules an entity triggered,
// ordered by kill-chain phase. Entity is a validated host or source token and
// Line/EndLine bound the evidence span; neither echoes captured text.
type Incident struct {
	Entity      string   `json:"entity,omitempty"`
	Severity    string   `json:"severity"`
	Line        int      `json:"line,omitempty"`
	EndLine     int      `json:"end_line,omitempty"`
	Phases      []string `json:"phases"`
	Rules       []string `json:"rules"`
	Techniques  []string `json:"techniques,omitempty"`
	Summary     string   `json:"summary"`
	Containment string   `json:"containment"`
}

// Report is the structured JSON output produced by every redteam analyzer.
type Report struct {
	Check     string     `json:"check"`
	Verdict   string     `json:"verdict"`
	Reviewed  int        `json:"reviewed"`
	Findings  []Finding  `json:"findings"`
	Incidents []Incident `json:"incidents,omitempty"`
	IOCs      *IOCSet    `json:"iocs,omitempty"`
	TTPs      []string   `json:"ttps,omitempty"`
	Gaps      []string   `json:"gaps,omitempty"`
	Notes     []string   `json:"notes,omitempty"`
}

// IOCSet holds deduplicated, sorted indicators extracted during recon.
type IOCSet struct {
	IPv4    []string `json:"ipv4,omitempty"`
	IPv6    []string `json:"ipv6,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
	Domains []string `json:"domains,omitempty"`
	URLs    []string `json:"urls,omitempty"`
	Ports   []string `json:"ports,omitempty"`
	Emails  []string `json:"emails,omitempty"`
	SHA256  []string `json:"sha256,omitempty"`
}

func readBounded(in io.Reader, limit int) (string, error) {
	data, err := io.ReadAll(io.LimitReader(in, int64(limit)+1))
	if err != nil {
		return "", errors.New("could not read evidence")
	}
	if len(data) > limit {
		return "", errors.New("evidence exceeds maximum size limit")
	}
	if strings.TrimSpace(string(data)) == "" {
		return "", errors.New("evidence is empty")
	}
	return string(data), nil
}

// finalizeVerdict sets the closed verdict vocabulary: incomplete, actionable,
// or clear. It also derives TTPs from findings when a check did not set them.
func finalizeVerdict(r *Report) {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	switch {
	case len(r.Gaps) > 0:
		r.Verdict = "incomplete"
	case len(r.Findings) > 0:
		r.Verdict = "actionable"
	default:
		r.Verdict = "clear"
	}
	if r.TTPs == nil {
		r.TTPs = collectTTPs(r.Findings)
	}
}

func collectTTPs(findings []Finding) []string {
	seen := make(map[string]struct{}, len(findings))
	var out []string
	for _, f := range findings {
		if f.Technique == "" {
			continue
		}
		if _, ok := seen[f.Technique]; ok {
			continue
		}
		seen[f.Technique] = struct{}{}
		out = append(out, f.Technique)
	}
	sort.Strings(out)
	return out
}

// flagOnce records a finding at most once per rule, keeping the first line.
func (r *Report) flagOnce(rule string, line int, severity, phase, technique, remediation string) {
	for _, f := range r.Findings {
		if f.Rule == rule {
			return
		}
	}
	r.Findings = append(r.Findings, Finding{
		Rule: rule, Line: line, Severity: severity,
		Phase: phase, Technique: technique, Remediation: remediation,
	})
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
