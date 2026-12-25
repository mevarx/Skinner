package redteam

import (
	"io"
	"regexp"
	"strings"
)

// secretPattern is one high-signal credential format. Class names the secret
// for the operator; the matched value never leaves this file. Guard marks a
// pattern whose captured value is checked for placeholders.
type secretPattern struct {
	class       string
	technique   string
	severity    string
	re          *regexp.Regexp
	guard       bool
	fallback    bool
	remediation string
}

const rotateCredential = "Rotate the credential, invalidate every session or token it could have minted, and search the remaining evidence for the same class to bound the exposure."

var secretPatterns = []secretPattern{
	{
		class:       "aws-access-key",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "aws-secret-key",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`(?i)\baws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9+/=]{40})\b`),
		guard:       true,
		remediation: rotateCredential,
	},
	{
		class:       "private-key",
		technique:   "T1552.004",
		severity:    "high",
		re:          regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ ){0,2}PRIVATE KEY(?: BLOCK)?-----`),
		remediation: "Treat the key pair as compromised, remove the private half from every artifact it touched, and issue a replacement. Revoke anything signed or encrypted with it.",
	},
	{
		class:       "github-token",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`),
		remediation: rotateCredential,
	},
	{
		class:       "gitlab-token",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "npm-token",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "pypi-token",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{20,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "slack-token",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "slack-webhook",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bhttps://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}`),
		remediation: "Delete or rotate the incoming webhook so the captured URL can no longer post to the channel; then search the remaining evidence for other webhook URLs.",
	},
	{
		class:       "discord-webhook",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`(?i)\bhttps://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]{5,}/[A-Za-z0-9_-]{20,}`),
		remediation: "Delete or rotate the webhook so the captured URL can no longer post to the channel; then search the remaining evidence for other webhook URLs.",
	},
	{
		class:       "stripe-key",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "sendgrid-key",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "gcp-api-key",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "gcp-oauth-token",
		technique:   "T1528",
		severity:    "high",
		re:          regexp.MustCompile(`\bya29\.[A-Za-z0-9_-]{20,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "sk-api-key",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`\bsk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "bearer-token",
		technique:   "T1528",
		severity:    "high",
		re:          regexp.MustCompile(`(?i)\bauthorization\s*:\s*bearer\s+[A-Za-z0-9._~+/=-]{12,}`),
		remediation: rotateCredential,
	},
	{
		class:       "basic-auth-header",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`(?i)\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/=]{12,}`),
		remediation: rotateCredential,
	},
	{
		class:       "x-api-key",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`(?i)\bx-api-key\s*:\s*[A-Za-z0-9._~+/=-]{12,}`),
		remediation: rotateCredential,
	},
	{
		class:       "basic-auth-url",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{3,}@`),
		remediation: rotateCredential,
	},
	{
		class:       "jwt",
		technique:   "T1539",
		severity:    "medium",
		re:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		remediation: rotateCredential,
	},
	{
		class:       "session-cookie",
		technique:   "T1539",
		severity:    "medium",
		re:          regexp.MustCompile(`(?i)\bset-cookie\s*:\s*[a-z0-9_.-]*(?:sess(?:id|ion)?|sid|auth|token|jwt)[a-z0-9_.-]*=`),
		remediation: rotateCredential,
	},
	{
		class:       "session-cookie",
		technique:   "T1539",
		severity:    "medium",
		re:          regexp.MustCompile(`(?i)(?:^|[^-\w])cookie\s*:\s*[^\n]*?[a-z0-9_.-]*(?:sess(?:id|ion)?|sid|auth|token|jwt)[a-z0-9_.-]*=`),
		remediation: rotateCredential,
	},
	{
		class:       "credential-parameter",
		technique:   "T1552.001",
		severity:    "high",
		re:          regexp.MustCompile(`(?i)[?&;](?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|token|client[_-]?secret|x-amz-signature|signature)=[^\s&;"']{6,}`),
		remediation: rotateCredential,
	},
	{
		class:       "credential-assignment",
		technique:   "T1552.001",
		severity:    "medium",
		re:          regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|token|client[_-]?secret)\s*[:=]\s*["']?([A-Za-z0-9+/_.~-]{12,})`),
		guard:       true,
		fallback:    true,
		remediation: rotateCredential,
	},
}

var credentialPlaceholders = []string{
	"example", "changeme", "change_me", "redacted", "placeholder", "your-", "your_",
	"dummy", "xxxx", "<", "${", "{{", "***", "sample", "fixme", "todo",
}

func isPlaceholder(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range credentialPlaceholders {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// AuditCreds reviews captured evidence offline and reports which credential
// classes it exposes. It names the class and the line, never the value: a
// report may leave the workspace, and echoing a secret turns the report into a
// second leak. Count is the number of matching lines in the same class.
func AuditCreds(in io.Reader) Report {
	report := Report{Check: "creds", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}
	lower := strings.ToLower(raw)
	if !strings.Contains(raw, "=") && !strings.Contains(raw, ":") && !strings.Contains(lower, "bearer") {
		report.Gaps = []string{"evidence does not contain captured auth logs, HTTP headers, session captures, or configuration; supply the collected artifact"}
		finalizeVerdict(&report)
		return report
	}
	report.Reviewed = numberLines(raw)

	counts := make(map[string]int)
	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		matched := false
		lineRules := make(map[string]bool)
		for _, p := range secretPatterns {
			m := p.re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if p.guard && len(m) > 1 && isPlaceholder(m[1]) {
				continue
			}
			if p.fallback && matched {
				continue
			}
			matched = true
			rule := "creds-" + p.class
			if !lineRules[rule] {
				lineRules[rule] = true
				counts[rule]++
			}
			report.flagOnce(rule, idx+1, p.severity, "credential-access", p.technique, p.class+" exposed; "+p.remediation)
		}
	}
	for i := range report.Findings {
		if count := counts[report.Findings[i].Rule]; count > 0 {
			report.Findings[i].Count = count
		}
	}
	finalizeVerdict(&report)
	return report
}
