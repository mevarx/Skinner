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
	"T1593":     {"reconnaissance", "Consolidate the open-source discovery findings and restrict exposed information; keep collection offline."},
	"T1595":     {"reconnaissance", "Confirm scope boundaries; stage active probes only against authorized lab hosts."},
	"T1595.002": {"reconnaissance", "Fingerprint disclosed services from captured responses and match versions against offline CVE data before planning probes."},
	"T1195.002": {"resource-development", "Pin and verify every base image digest before building offensive tooling images."},
	"T1105":     {"resource-development", "Stage tool transfer through one approved lab channel with checksum verification."},
	"T1587.001": {"resource-development", "Inventory the staged capability artifacts and verify provenance; presence in the workspace does not prove deployment."},
	"T1190":     {"initial-access", "Confirm the public-facing entry point and exploit prerequisites offline, then validate against the authorized lab instance with synthetic data."},
	"T1566":     {"initial-access", "Block the phishing host or sender, preserve the lure, and notify recipients; never replay captured credentials."},
	"T1610":     {"execution", "Deploy a controlled container in the lab to validate the deployment primitive."},
	"T1059":     {"execution", "Plan command-execution validation only in the disposable lab sandbox; keep payloads synthetic and capture the invocation for replay."},
	"T1059.001": {"execution", "Use encoded PowerShell only in the lab; keep the exact encoded string for detection replay."},
	"T1059.007": {"execution", "Review the client-side script sink and confirm input control with a local fixture; never exercise it against a live target."},
	"T1204.002": {"execution", "Quarantine the macro-bearing document, identify recipients, and block the macro execution path it used."},
	"T1505.003": {"persistence", "Quarantine the web-shell artifact, review web-server child processes, and rotate credentials the application could reach."},
	"T1543.003": {"persistence", "Inspect the installed service image path and signer, remove the service, and review remote-execution paths that created it."},
	"T1068":     {"privilege-escalation", "Confirm the vulnerability class and affected version offline, then validate local escalation only on a snapshot-backed lab VM."},
	"T1134":     {"privilege-escalation", "Inspect token-impersonation primitives and confirm the privilege context; validate token duplication only on a disposable lab host."},
	"T1134.001": {"privilege-escalation", "Identify which service account holds SeImpersonate or SeAssignPrimaryToken and remove it from accounts that do not need it."},
	"T1611":     {"privilege-escalation", "Validate container-to-host escape on an isolated lab node with snapshots before and after."},
	"T1027":     {"defense-evasion", "Decode or deobfuscate the captured artifact in an isolated analysis environment; record behavior rather than the blob."},
	"T1070.004": {"defense-evasion", "Review tool tempo and repetition; batch work and cap concurrency so telemetry does not carry the signature."},
	"T1600":     {"defense-evasion", "Review weak-crypto or weakened-configuration paths; establish the protected asset and a concrete attack before reporting."},
	"T1003":     {"credential-access", "Collect only lab-local dump artifacts with synthetic accounts; map the credential-access primitive before considering a host."},
	"T1003.001": {"credential-access", "Run credential tooling only against lab VMs with synthetic accounts and no EDR feed."},
	"T1003.002": {"credential-access", "Review captured hive-extraction commands against lab snapshots; rotate local and domain credentials the host could hold."},
	"T1056.003": {"credential-access", "The capture shows a credential-harvesting form or relay; block the host, force re-authentication, and preserve the artifact."},
	"T1078":     {"credential-access", "Treat the account as compromised: revoke sessions and tokens, reset its password, and review post-logon activity."},
	"T1110":     {"credential-access", "Block the guessing source and check for a subsequent success; validate spray thresholds only against lab accounts."},
	"T1110.003": {"credential-access", "Password spraying pattern: check for a successful logon after the failures and rotate any account that authenticated."},
	"T1187":     {"credential-access", "Block the coerced protocol at the host firewall and require SMB signing and LDAP channel binding; validate coercion only in a lab domain."},
	"T1528":     {"credential-access", "Check whether workload identity tokens are auto-mounted; treat any reachable token as compromised."},
	"T1539":     {"credential-access", "Session cookie or relay captured; invalidate sessions, shorten cookie lifetime, and bind sessions to the client."},
	"T1552":     {"credential-access", "Treat embedded secrets as burned: record class and location only, rotate them, and search for reuse."},
	"T1552.001": {"credential-access", "Treat captured secrets as burned: record class and location only, then rotate and check for reuse."},
	"T1552.004": {"credential-access", "Private key material was exposed; remove it from every artifact, revoke what it signed or encrypted, and issue a replacement."},
	"T1552.005": {"credential-access", "Test metadata reachability from a lab workload; capture credential class and scope, never the value."},
	"T1555.004": {"credential-access", "Trace DPAPI backup or master-key access to its requesting account and force a reset of credentials protected by the affected keys."},
	"T1557":     {"credential-access", "Adversary-in-the-middle relay or TLS downgrade detected; block the host, invalidate proxied sessions, and force re-authentication."},
	"T1558":     {"credential-access", "Kerberos and AD abuse tooling or telemetry captured; correlate TGT/TGS requests and rotate affected service-account keys."},
	"T1558.003": {"credential-access", "Correlate the service-ticket request with its account, check for an RC4 downgrade, and rotate any ticket that left the domain."},
	"T1558.004": {"credential-access", "Find accounts with pre-authentication disabled, enable it, and rotate passwords of accounts whose AS-REP left the domain."},
	"T1649":     {"credential-access", "Review the certificate request and template permissions, revoke issued certificates, and remove over-broad enrollment rights."},
	"T1083":     {"discovery", "Enumerate exposed admin and dev endpoints; record status codes and auth behavior in the engagement notes."},
	"T1087.002": {"discovery", "Map directory-enumeration queries to logon and LDAP telemetry; validate queries only against a lab directory."},
	"T1016":     {"discovery", "Map internal address ranges and reachable segments from captured telemetry."},
	"T1021":     {"lateral-movement", "Map remote-execution paths from captured logs; validate alternate-protocol reach only between isolated lab hosts."},
	"T1005":     {"collection", "Identify the data store the sink reaches and prove collection only against a harmless local fixture with synthetic content."},
	"T1071":     {"command-and-control", "Match the beacon pattern to the C2 profile and plan containment before any lab replay; keep callbacks inside the lab namespace."},
	"T1071.001": {"command-and-control", "Keep C2 inside the lab network namespace; never point callbacks at production egress."},
	"T1090":     {"command-and-control", "Inventory the tunnel endpoints and block the egress destination; reproduce forwarding only inside the lab network."},
	"T1041":     {"exfiltration", "Prove exfiltration paths with synthetic canary data and explicit rate caps."},
	"T1567":     {"exfiltration", "Block the third-party destination and inspect the capture for other harvested fields; prove exfiltration paths only with synthetic canaries."},
	"T1485":     {"impact", "Keep destructive primitives out of the automated path; require a manual checkpoint per target."},
	"T1565":     {"impact", "Review the tampered artifact or data path; verify integrity against a known-good digest and restore from a trusted copy."},
}

// phaseRole maps a kill-chain phase to the roster role best placed to own the
// next validation step when no technique-specific route applies.
var phaseRole = map[string]string{
	"reconnaissance":       "recon",
	"resource-development": "kit",
	"initial-access":       "exploit",
	"execution":            "exploit",
	"persistence":          "detection",
	"privilege-escalation": "exploit",
	"defense-evasion":      "detection",
	"credential-access":    "creds",
	"discovery":            "recon",
	"lateral-movement":     "detection",
	"collection":           "kit",
	"command-and-control":  "detection",
	"exfiltration":         "detection",
	"impact":               "verifier",
}

// ttpRoleCatalog pins techniques whose owning role is more specific than the
// phase default, so redteam_plan routes work to the roster role whose contract
// names that evidence.
var ttpRoleCatalog = map[string]string{
	"T1610":     "surface",
	"T1611":     "surface",
	"T1566":     "phishing",
	"T1056.003": "phishing",
	"T1027":     "kit",
	"T1195.002": "kit",
	"T1105":     "arsenal",
	"T1587.001": "arsenal",
	"T1070.004": "opsec",
	"T1485":     "opsec",
	"T1565":     "verifier",
	"T1558":     "detection",
	"T1558.003": "detection",
	"T1558.004": "detection",
	"T1110.003": "detection",
}

// techniqueRole returns the roster role that owns a technique, or "" when the
// technique is unknown and should stay unmapped.
func techniqueRole(technique string) string {
	technique = strings.ToUpper(strings.TrimSpace(technique))
	if role, ok := ttpRoleCatalog[technique]; ok {
		return role
	}
	info, ok := ttpCatalog[technique]
	if !ok {
		return ""
	}
	return phaseRole[info.phase]
}

// Plan turns captured evidence or an earlier report into an ordered engagement
// plan. It extracts ATT&CK technique IDs, maps each to a phase, owning roster
// role, and operator action, and sorts them by kill-chain order. Fully offline
// and deterministic.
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
			Role:        techniqueRole(technique),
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
