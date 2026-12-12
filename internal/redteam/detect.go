package redteam

import (
	"io"
	"regexp"
	"sort"
	"strings"
)

// detectionRule is one host, network, or authentication signature. Patterns
// match captured evidence only; a finding records the rule, line, and a fixed
// indicator, never the matched text, so a report cannot become a second leak.
type detectionRule struct {
	id          string
	severity    string
	phase       string
	technique   string
	indicator   string
	remediation string
	patterns    []*regexp.Regexp
}

// burstRule flags a repeated low-signal event only when it crosses a
// threshold. Counting happens over trimmed lines and stores no field values.
type burstRule struct {
	id          string
	severity    string
	phase       string
	technique   string
	indicator   string
	remediation string
	pattern     *regexp.Regexp
	threshold   int
}

func mustRE(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

var detectionRules = []detectionRule{
	{
		id:          "detect-lsass-access",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1003.001",
		indicator:   "LSASS access or minidump creation",
		remediation: "Collect the process tree, image path, and signer around the matched line, then isolate the host before rotating any credential that was present in LSASS.",
		patterns: mustRE(
			`(?i)\b(?:mimikatz|sekurlsa|nanodump|lsassy|pypykatz)\b`,
			`(?i)\bprocdump(?:64)?(?:\.exe)?\b[^\n]*\blsass\b`,
			`(?i)\bcomsvcs\.dll\b[^\n]*\bminidump\b`,
			`(?i)\blsass\b[^\n]*\b(?:minidump|dump)\b`,
		),
	},
	{
		id:          "detect-sam-ntds",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1003.002",
		indicator:   "SAM, SYSTEM, or NTDS registry-hive extraction",
		remediation: "Identify the account and process that touched the hives, preserve the copy for evidence, and rotate every local and domain credential the host could hold.",
		patterns: mustRE(
			`(?i)\bvssadmin\b[^\n]*\b(?:create|delete)\b[^\n]*\bshadow\b`,
			`(?i)\bntdsutil\b`,
			`(?i)\b(?:esentutl|secretsdump|diskshadow)\b`,
			`(?i)\breg(?:\.exe)?\s+save\b[^\n]*\b(?:sam|system|security)\b`,
		),
	},
	{
		id:          "detect-dpapi",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1555.004",
		indicator:   "DPAPI backup-key or master-key access",
		remediation: "Trace the backup-key read to its requesting account, then force a reset of every credential protected by the affected DPAPI master keys.",
		patterns: mustRE(
			`(?i)\b(?:sharpdpapi|backupkey|masterkey)\b`,
			`(?i)\bdpapi\b[^\n]*\b(?:backup|master|credential|blob)\b`,
		),
	},
	{
		id:          "detect-kerberoast",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1558.003",
		indicator:   "Kerberoasting service-ticket request",
		remediation: "Correlate the service-ticket request with the requesting account, check for an RC4 downgrade, and rotate the service account if a ticket left the domain.",
		patterns: mustRE(
			`(?i)\bkerberoast(?:ing)?\b`,
			`(?i)\b4769\b[^\n]*\b(?:0x17|rc4|service)\b`,
			`(?i)\b(?:rubeus|targetedkerberoast)\b`,
		),
	},
	{
		id:          "detect-asrep-roast",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1558.004",
		indicator:   "AS-REP roasting pre-authentication bypass",
		remediation: "Find accounts with pre-authentication disabled, enable it, and rotate the passwords of any account whose AS-REP left the domain.",
		patterns: mustRE(
			`(?i)\bas-?rep\b`,
			`(?i)\basreproast\b`,
			`(?i)\b4768\b[^\n]*\b(?:pre-?auth|no preauth|0x0)\b`,
		),
	},
	{
		id:          "detect-adcs-abuse",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1649",
		indicator:   "AD CS certificate-template or PKINIT abuse",
		remediation: "Review the certificate request and template permissions, revoke any issued certificate, and remove enrollment rights that let a low-privileged account impersonate another principal.",
		patterns: mustRE(
			`(?i)\b(?:certipy|pkinit|esc[1-8]|adcs)\b`,
			`(?i)\b(?:certificate services|enrollment)\b[^\n]*\b(?:template|requester|esc)\b`,
		),
	},
	{
		id:          "detect-coercion",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1187",
		indicator:   "coerced authentication",
		remediation: "Identify the coerced host and the listening relay, block the coerced protocol at the host firewall, and require SMB signing and LDAP channel binding.",
		patterns: mustRE(
			`(?i)\b(?:petitpotam|dfscoerce|printerbug|spoolsample|coercer|efsrpc)\b`,
		),
	},
	{
		id:          "detect-token-theft",
		severity:    "high",
		phase:       "privilege-escalation",
		technique:   "T1134",
		indicator:   "access-token or impersonation abuse",
		remediation: "Collect the process tree and the token user, then contain the host: token theft is local privilege escalation and the stolen token may already have been reused.",
		patterns: mustRE(
			`(?i)\b(?:incognito|juicypotato|rottentomato|printspoofer|godpotato|sweetpotato|efspotato|remotepotato|fullpowers)\b`,
		),
	},
	{
		id:          "detect-impersonation-privilege",
		severity:    "medium",
		phase:       "privilege-escalation",
		technique:   "T1134.001",
		indicator:   "token-impersonation privilege present",
		remediation: "Check which service account holds the privilege and whether an unexpected child process inherited it; remove the privilege from accounts that do not need it.",
		patterns: mustRE(
			`(?i)\bSe(?:Impersonate|AssignPrimaryToken)Privilege\b`,
		),
	},
	{
		id:          "detect-lateral-tools",
		severity:    "high",
		phase:       "lateral-movement",
		technique:   "T1021",
		indicator:   "remote-execution tooling",
		remediation: "Correlate the remote logon with the source host, review service and process creation on the target, and disable the remote-execution path that was used.",
		patterns: mustRE(
			`(?i)\b(?:psexec|smbexec|wmiexec|atexec|evil-winrm|winrmexec|impacket|crackmapexec|netexec)\b`,
		),
	},
	{
		id:          "detect-remote-service",
		severity:    "medium",
		phase:       "lateral-movement",
		technique:   "T1543.003",
		indicator:   "remote service installation",
		remediation: "Inspect the installed service image path and signer, then remove the service and the binary it launched.",
		patterns: mustRE(
			`(?i)\b7045\b[^\n]*\b(?:psexesvc|remcom|paexec|winrm|nessus|beacon)\b`,
		),
	},
	{
		id:          "detect-tunnel",
		severity:    "high",
		phase:       "command-and-control",
		technique:   "T1090",
		indicator:   "tunneling or port forwarding",
		remediation: "Map the tunnel endpoints, block the egress destination, and inspect what crossed the tunnel before it was closed.",
		patterns: mustRE(
			`(?i)\b(?:chisel|ligolo|socat|plink|proxychains|frp|ngrok|iodine|dnscat2?)\b`,
			`(?i)\bssh(?:\.exe)?\b[^\n]*\s-(?:r|l|d)\s`,
		),
	},
	{
		id:          "detect-c2-beacon",
		severity:    "high",
		phase:       "command-and-control",
		technique:   "T1071",
		indicator:   "known C2 framework or beacon",
		remediation: "Block the C2 destination at the edge, isolate the beaconing host, and hunt for the same destination or jitter pattern elsewhere in the estate.",
		patterns: mustRE(
			`(?i)\b(?:cobaltstrike|cobalt strike|meterpreter|sliver|havoc|mythic|empire)\b`,
			`(?i)\bbeacon\b[^\n]*\b(?:c2|command|checkin|callback|jitter)\b`,
		),
	},
	{
		id:          "detect-reverse-shell",
		severity:    "high",
		phase:       "execution",
		technique:   "T1059",
		indicator:   "reverse-shell one-liner",
		remediation: "Kill the shell process, block the callback destination, and inspect the parent process that spawned it.",
		patterns: mustRE(
			`(?i)/dev/tcp/`,
			`(?i)\b(?:nc|ncat|netcat)\b[^\n]*\s-e\s`,
			`(?i)\bbash\s+-i\b`,
			`(?i)\bpowershell(?:\.exe)?\b[^\n]*\b(?:net\.sockets|tcpclient|invoke-expression|iex)\b`,
			`(?i)\bpython[0-9.]*\b[^\n]*\bsocket\b[^\n]*\bconnect\b`,
			`(?i)\bperl\b[^\n]*\bsocket\b`,
			`(?i)\bphp\b[^\n]*\bfsockopen\b`,
			`(?i)\bruby\b[^\n]*\btcpsocket\b`,
		),
	},
	{
		id:          "detect-webshell",
		severity:    "high",
		phase:       "persistence",
		technique:   "T1505.003",
		indicator:   "web-shell artifact",
		remediation: "Quarantine the file, review the web-server account's child processes, and rotate any credential the application could reach.",
		patterns: mustRE(
			`(?i)\b(?:c99|r57|b374k|wso)\b`,
			`(?i)\b(?:cmd|shell|upload|backdoor|webshell)\.(?:php|aspx|ashx|jsp|jspx|js)\b`,
		),
	},
	{
		id:          "detect-phishing-kit",
		severity:    "high",
		phase:       "initial-access",
		technique:   "T1566",
		indicator:   "phishing or reverse-proxy kit",
		remediation: "Block the kit host, invalidate sessions it proxied, and notify the population that was sent the lure.",
		patterns: mustRE(
			`(?i)\b(?:evilginx|modlishka|gophish|phishlet|muraena|kingphisher)\b`,
		),
	},
	{
		id:          "detect-macro-doc",
		severity:    "medium",
		phase:       "execution",
		technique:   "T1204.002",
		indicator:   "macro document payload",
		remediation: "Quarantine the document, identify every recipient, and block the macro execution path that the document used.",
		patterns: mustRE(
			`(?i)\b(?:autoopen|document_open|workbook_open|auto_open)\b`,
			`(?i)\b(?:vba|macro)\b[^\n]*\b(?:shell|createobject|wscript|powershell|chr\()`,
		),
	},
	{
		id:          "detect-ad-discovery",
		severity:    "medium",
		phase:       "discovery",
		technique:   "T1087.002",
		indicator:   "AD enumeration tooling",
		remediation: "Correlate the directory queries with the requestor, check for a collector output file, and limit the directory rights that made the enumeration useful.",
		patterns: mustRE(
			`(?i)\b(?:sharphound|bloodhound|powerview|adfind|group3r|gpoowned|ldapsearch|adidnsdump|windapsearch)\b`,
		),
	},
	{
		id:          "detect-password-attack",
		severity:    "medium",
		phase:       "credential-access",
		technique:   "T1110",
		indicator:   "password-guessing tooling",
		remediation: "Block the source, check for a successful logon after the guesses, and rotate any account that authenticated during the window.",
		patterns: mustRE(
			`(?i)\b(?:hydra|medusa|hashcat|johnny|johntheripper|john the ripper|kerbrute|crackmapexec|netexec|maskprocessor|kwprocessor)\b`,
		),
	},
	{
		id:          "detect-scanner-ua",
		severity:    "medium",
		phase:       "reconnaissance",
		technique:   "T1595",
		indicator:   "scanner user-agent or tool",
		remediation: "Identify the source, rate-limit it, and review which paths or ports it reached before the scan stopped.",
		patterns: mustRE(
			`(?i)\b(?:nmap|nikto|sqlmap|gobuster|dirsearch|ffuf|feroxbuster|masscan|zaproxy|owasp zap|burp(?:suite|p)?|wpscan|nuclei|katana|dalfox|rustscan|zmap|whatweb)\b`,
		),
	},
}

var burstRules = []burstRule{
	{
		id:          "detect-auth-spray",
		severity:    "high",
		phase:       "credential-access",
		technique:   "T1110.003",
		indicator:   "failed-logon burst",
		remediation: "Group the failures by source and account, check for a successful logon after the burst, and lock or rotate the targeted accounts.",
		pattern:     regexp.MustCompile(`(?i)(\b4625\b|\b4771\b|\b4776\b|failed password|invalid user|authentication failure|logon failure)`),
		threshold:   10,
	},
	{
		id:          "detect-web-bruteforce",
		severity:    "medium",
		phase:       "reconnaissance",
		technique:   "T1595.002",
		indicator:   "403/404 response burst",
		remediation: "Group the requests by source and path, check whether the user-agent is a known scanner, and rate-limit or block the source at the edge.",
		pattern:     regexp.MustCompile(`(?i)\b(?:GET|POST|HEAD|PUT|DELETE)\b[^\n]*\b(?:403|404)\b`),
		threshold:   20,
	},
}

func (r detectionRule) matches(line string) bool {
	for _, re := range r.patterns {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

func (r *Report) flagDetection(rule detectionRule, line int) {
	for _, f := range r.Findings {
		if f.Rule == rule.id {
			return
		}
	}
	r.Findings = append(r.Findings, Finding{
		Rule: rule.id, Line: line, Severity: rule.severity, Phase: rule.phase,
		Technique: rule.technique, Indicator: rule.indicator, Remediation: rule.remediation,
	})
}

func (r *Report) flagBurst(rule burstRule, first, last, count int) {
	r.Findings = append(r.Findings, Finding{
		Rule: rule.id, Line: first, EndLine: last, Count: count,
		Severity: rule.severity, Phase: rule.phase, Technique: rule.technique,
		Indicator: rule.indicator, Remediation: rule.remediation,
	})
}

// AuditDetect hunts captured host, network, and authentication telemetry for
// the observables each capability class leaves. It is deterministic and
// line-oriented: it never fetches, resolves, or executes anything, and it
// records a rule, a line, and a fixed indicator, never the matched text. Hits
// on the same entity are then folded into ordered incidents, and a failed-logon
// burst followed by a success is reported as a compromised account.
func AuditDetect(in io.Reader) Report {
	report := Report{Check: "detect", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	report.Reviewed = len(lines)

	var hits []stageHit
	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		entity := lineEntity(line)
		for _, rule := range detectionRules {
			if !rule.matches(line) {
				continue
			}
			report.flagDetection(rule, idx+1)
			hits = append(hits, stageHit{
				line: idx + 1, entity: entity, rule: rule.id,
				phase: rule.phase, technique: rule.technique, severity: rule.severity,
			})
		}
	}

	for _, rule := range burstRules {
		first, last, count := 0, 0, 0
		counts := make(map[string]int)
		for idx, rawLine := range lines {
			if !rule.pattern.MatchString(rawLine) {
				continue
			}
			if count == 0 {
				first = idx + 1
			}
			last = idx + 1
			count++
			if entity := lineEntity(rawLine); entity != "" {
				counts[entity]++
			}
		}
		if count < rule.threshold {
			continue
		}
		report.flagBurst(rule, first, last, count)
		hits = append(hits, stageHit{
			line: first, entity: dominantEntity(counts), rule: rule.id,
			phase: rule.phase, technique: rule.technique, severity: rule.severity,
		})
	}

	if successLine, firstFailure, failures := detectSpraySuccess(lines); successLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: spraySuccessRule.id, Line: firstFailure, EndLine: successLine, Count: failures,
			Severity: spraySuccessRule.severity, Phase: spraySuccessRule.phase,
			Technique: spraySuccessRule.technique, Indicator: spraySuccessRule.indicator,
			Remediation: spraySuccessRule.remediation,
		})
		hits = append(hits, stageHit{
			line: firstFailure, entity: lineEntity(lines[successLine-1]), rule: spraySuccessRule.id,
			phase: spraySuccessRule.phase, technique: spraySuccessRule.technique, severity: spraySuccessRule.severity,
		})
	}

	report.Incidents, report.Notes = correlateDetect(hits)
	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].Line != report.Findings[j].Line {
			return report.Findings[i].Line < report.Findings[j].Line
		}
		return report.Findings[i].Rule < report.Findings[j].Rule
	})
	finalizeVerdict(&report)
	return report
}
