package redteam

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

const (
	DefaultSameToolLimit  = 20
	DefaultTotalToolLimit = 40
	DefaultBurstLimit     = 5
)

// ReviewOpsec reviews Skinner headless JSONL for operational-security
// footprint: repeated tooling, noisy total volume, burst tempo against one
// timestamp, and destructive or credential-theft command signatures. It is
// static and offline; it never invokes a tool or an adviser.
func ReviewOpsec(in io.Reader, sameLimit, totalLimit int) Report {
	report := Report{Check: "opsec", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}
	if sameLimit <= 0 || totalLimit <= 0 {
		report.Gaps = []string{"opsec thresholds must be positive"}
		finalizeVerdict(&report)
		return report
	}

	var lastTool string
	sameCalls, totalCalls := 0, 0
	sameReported, totalReported, burstReported := false, false, false
	tsCounts := make(map[string]int)

	for lineNo, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		var event struct {
			Type string          `json:"type"`
			Tool string          `json:"tool"`
			Args json.RawMessage `json:"args"`
			Text string          `json:"text"`
			TS   json.RawMessage `json:"ts"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			report.Gaps = append(report.Gaps, "invalid JSONL event at line "+strconv.Itoa(lineNo+1))
			continue
		}
		if event.Type != "tool_result" {
			continue
		}
		if event.Tool == "" || len(event.Tool) > 128 {
			report.Gaps = append(report.Gaps, "tool result has no valid tool name at line "+strconv.Itoa(lineNo+1))
			continue
		}
		report.Reviewed++
		totalCalls++

		payload := strings.ToLower(event.Text + " " + string(event.Args))
		if containsAny(payload, []string{"rm -rf", "drop table", "truncate table", "mkfs", "vssadmin delete", "bcdedit /set", "del /f", "format c:"}) {
			report.flagOnce("opsec-destructive-action", lineNo+1, "high", "impact", "T1485",
				"Destructive primitives belong behind a manual checkpoint; keep them out of the automated path so a bad turn cannot burn a target.")
		}
		if containsAny(payload, []string{"mimikatz", "sekurlsa", "lsass", "procdump"}) {
			report.flagOnce("opsec-credential-tooling", lineNo+1, "high", "credential-access", "T1003.001",
				"Credential tooling is loud on the endpoint; run it only against lab VMs with synthetic accounts and no EDR feed.")
		}

		if event.Tool == lastTool {
			sameCalls++
		} else {
			lastTool, sameCalls = event.Tool, 1
			sameReported = false
		}
		if sameCalls >= sameLimit && !sameReported {
			report.Findings = append(report.Findings, Finding{
				Rule: "opsec-same-tool-loop", Line: lineNo + 1, Severity: "medium",
				Phase: "defense-evasion", Technique: "T1070.004",
				Remediation: "A long identical-tool run leaves a clean beacon in telemetry; vary or batch the work and check the run is still progressing.",
			})
			sameReported = true
		}
		if totalCalls >= totalLimit && !totalReported {
			report.Findings = append(report.Findings, Finding{
				Rule: "opsec-total-tool-volume", Line: lineNo + 1, Severity: "low",
				Phase: "defense-evasion", Technique: "T1070.004",
				Remediation: "High tool volume correlates with noisy automation; review the run for unnecessary calls before it becomes the signature.",
			})
			totalReported = true
		}

		if ts := jsonScalar(event.TS); ts != "" && ts != "null" {
			tsCounts[ts]++
			if tsCounts[ts] >= DefaultBurstLimit && !burstReported {
				report.Findings = append(report.Findings, Finding{
					Rule: "opsec-burst-tempo", Line: lineNo + 1, Severity: "medium",
					Phase: "defense-evasion", Technique: "T1070.004",
					Remediation: "Five or more results share one timestamp; rate-based detection sees the burst, so spread the tempo or cap concurrency.",
				})
				burstReported = true
			}
		}
	}

	if report.Reviewed == 0 && len(report.Gaps) == 0 {
		report.Gaps = []string{"no tool_result events found in evidence"}
	}
	finalizeVerdict(&report)
	return report
}

func jsonScalar(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}
