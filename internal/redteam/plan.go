package redteam

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

var phaseOrder = []string{
	"reconnaissance", "resource-development", "initial-access", "execution",
	"persistence", "privilege-escalation", "defense-evasion", "credential-access",
	"discovery", "lateral-movement", "collection", "command-and-control",
	"exfiltration", "impact", "unmapped",
}

type ttpInfo struct {
	phase  string
	action string
}

var ttpCatalog = map[string]ttpInfo{
	"T1592.002": {"reconnaissance", "Fingerprint exposed software versions from captured responses and match them against offline CVE data."},
	"T1595":     {"reconnaissance", "Confirm scope boundaries; stage active probes only against authorized lab hosts."},
	"T1083":     {"discovery", "Enumerate exposed admin and dev endpoints; record status codes and auth behavior in the engagement notes."},
	"T1016":     {"discovery", "Map internal address ranges and reachable segments from captured telemetry."},
	"T1195.002": {"resource-development", "Pin and verify every base image digest before building offensive tooling images."},
	"T1105":     {"resource-development", "Stage tool transfer through one approved lab channel with checksum verification."},
	"T1610":     {"execution", "Deploy a controlled container in the lab to validate the deployment primitive."},
	"T1611":     {"privilege-escalation", "Validate container-to-host escape on an isolated lab node with snapshots before and after."},
	"T1528":     {"credential-access", "Check whether workload identity tokens are auto-mounted; treat any reachable token as compromised."},
	"T1552.001": {"credential-access", "Treat captured secrets as burned: record class and location only, then rotate and check for reuse."},
	"T1552.005": {"credential-access", "Test metadata reachability from a lab workload; capture credential class and scope, never the value."},
	"T1003.001": {"credential-access", "Run credential tooling only against lab VMs with synthetic accounts and no EDR feed."},
	"T1059.001": {"execution", "Use encoded PowerShell only in the lab; keep the exact encoded string for detection replay."},
	"T1071.001": {"command-and-control", "Keep C2 inside the lab network namespace; never point callbacks at production egress."},
	"T1070.004": {"defense-evasion", "Review tool tempo and repetition; batch work and cap concurrency so telemetry does not carry the signature."},
	"T1041":     {"exfiltration", "Prove exfiltration paths with synthetic canary data and explicit rate caps."},
	"T1485":     {"impact", "Keep destructive primitives out of the automated path; require a manual checkpoint per target."},
}

// Plan turns captured evidence or an earlier report into an ordered engagement
// plan. It extracts ATT&CK technique IDs, maps each to a phase and operator
// action, and sorts them by kill-chain order. Fully offline and deterministic.
func Plan(in io.Reader) Report {
	report := Report{Check: "plan", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}
	report.Reviewed = numberLines(raw)

	seen := make(map[string]struct{})
	var techniques []string
	for _, match := range reAnyTechnique.FindAllString(raw, -1) {
		technique := strings.ToUpper(match)
		if _, ok := seen[technique]; ok {
			continue
		}
		seen[technique] = struct{}{}
		techniques = append(techniques, technique)
	}

	sort.SliceStable(techniques, func(i, j int) bool {
		ri, rj := phaseRank(techniques[i]), phaseRank(techniques[j])
		if ri != rj {
			return ri < rj
		}
		return techniques[i] < techniques[j]
	})

	for idx, technique := range techniques {
		info, ok := ttpCatalog[technique]
		if !ok {
			info = ttpInfo{"unmapped", "Define scope, prerequisites, and a lab-safe proof for this technique before scheduling it."}
		}
		report.Findings = append(report.Findings, Finding{
			Rule:        fmt.Sprintf("plan-step-%02d", idx+1),
			Severity:    "",
			Phase:       info.phase,
			Technique:   technique,
			Remediation: info.action,
		})
	}

	sortedTTPs := append([]string(nil), techniques...)
	sort.Strings(sortedTTPs)
	report.TTPs = sortedTTPs
	finalizeVerdict(&report)
	return report
}

func phaseRank(technique string) int {
	info, ok := ttpCatalog[technique]
	phase := "unmapped"
	if ok {
		phase = info.phase
	}
	for i, name := range phaseOrder {
		if name == phase {
			return i
		}
	}
	return len(phaseOrder)
}

func numberLines(raw string) int {
	count := 0
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}
