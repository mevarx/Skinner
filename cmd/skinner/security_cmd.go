package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

const maxSecurityEvidence = 64 << 10

var (
	responseStatus = regexp.MustCompile(`^HTTP/(?:1\.[01]|[23](?:\.0)?) [1-5][0-9]{2}(?: [\t\x20-\x7e]*)?$`)
	headerName     = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	deltaSeconds   = regexp.MustCompile(`^[0-9]+$`)
)

type securityFinding struct {
	Rule        string `json:"rule"`
	Line        int    `json:"line,omitempty"`
	Remediation string `json:"remediation"`
}

type securityReport struct {
	Check    string            `json:"check"`
	Verdict  string            `json:"verdict"`
	Reviewed int               `json:"reviewed"`
	Findings []securityFinding `json:"findings"`
	Gaps     []string          `json:"gaps,omitempty"`
}

type evidenceHeader struct {
	name, value string
	line        int
}

func newSecurityCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "security", Short: "Review captured HTTP evidence, tool events and asset inventories offline"}
	cmd.AddCommand(newSecurityInventoryCommand(), newSecurityMonitorCommand())
	for _, check := range []struct{ name, short string }{
		{"headers", "Check browser hardening headers on a captured HTTPS response"},
		{"cookies", "Check session-cookie attributes on a captured HTTPS response"},
	} {
		cmd.AddCommand(&cobra.Command{
			Use: check.name, Short: check.short, Args: cobra.NoArgs,
			Long: check.short + ". Read one headers-only HTTP response from stdin. Write a redacted JSON report; exit nonzero if the evidence is incomplete.",
			RunE: func(cmd *cobra.Command, _ []string) error {
				cmd.SilenceUsage = true
				return runSecurityReview(cmd.InOrStdin(), cmd.OutOrStdout(), check.name)
			},
		})
	}
	return cmd
}

func runSecurityReview(in io.Reader, out io.Writer, check string) error {
	report := securityReport{Check: check, Verdict: "pass", Findings: []securityFinding{}}
	headers, err := parseSecurityEvidence(in)
	if err != nil {
		report.Gaps = append(report.Gaps, err.Error())
	} else if check == "headers" {
		reviewSecurityHeaders(headers, &report)
	} else {
		reviewSecurityCookies(headers, &report)
	}
	return writeSecurityReport(out, report)
}

func writeSecurityReport(out io.Writer, report securityReport) error {
	if len(report.Gaps) > 0 {
		report.Verdict = "incomplete"
	} else if len(report.Findings) > 0 {
		report.Verdict = "blocked"
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return errors.New("could not write security report")
	}
	if report.Verdict == "incomplete" {
		return errors.New("security review incomplete; see JSON report")
	}
	return nil
}

func parseSecurityEvidence(in io.Reader) ([]evidenceHeader, error) {
	data, err := io.ReadAll(io.LimitReader(in, maxSecurityEvidence+1))
	if err != nil || len(data) > maxSecurityEvidence {
		return nil, errors.New("could not read evidence within the 64 KiB limit")
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if !responseStatus.MatchString(strings.TrimSuffix(lines[0], "\r")) {
		return nil, errors.New("expected a single HTTP response status line followed by headers")
	}
	var headers []evidenceHeader
	for i, raw := range lines[1:] {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" && i == len(lines)-2 {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !headerName.MatchString(name) || strings.ContainsFunc(value, func(r rune) bool {
			return r < ' ' && r != '\t' || r == 127
		}) {
			return nil, errors.New("expected header fields only; folded headers, bodies, and multiple responses are not supported")
		}
		headers = append(headers, evidenceHeader{strings.ToLower(name), strings.TrimSpace(value), i + 2})
	}
	return headers, nil
}

func reviewSecurityHeaders(headers []evidenceHeader, report *securityReport) {
	for _, rule := range []struct {
		field, id, remediation string
		valid                  func(string) bool
	}{
		{"strict-transport-security", "hsts-max-age", "Set one Strict-Transport-Security header with a positive max-age on HTTPS responses.", validHSTS},
		{"x-content-type-options", "mime-nosniff", "Set one X-Content-Type-Options: nosniff header.", func(v string) bool { return strings.EqualFold(v, "nosniff") }},
		{"referrer-policy", "referrer-policy", "Set one Referrer-Policy header to no-referrer, same-origin, strict-origin, or strict-origin-when-cross-origin.", func(v string) bool {
			switch strings.ToLower(v) {
			case "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin":
				return true
			}
			return false
		}},
	} {
		report.Reviewed++
		var first evidenceHeader
		count := 0
		for _, h := range headers {
			if h.name == rule.field {
				if count == 0 {
					first = h
				}
				count++
			}
		}
		if count != 1 || !rule.valid(first.value) {
			report.Findings = append(report.Findings, securityFinding{rule.id, first.line, rule.remediation})
		}
	}
}

func validHSTS(value string) bool {
	count := 0
	for directive := range strings.SplitSeq(value, ";") {
		name, seconds, ok := strings.Cut(strings.TrimSpace(directive), "=")
		if !strings.EqualFold(strings.TrimSpace(name), "max-age") {
			continue
		}
		count++
		seconds = strings.TrimSpace(seconds)
		if len(seconds) >= 2 && seconds[0] == '"' && seconds[len(seconds)-1] == '"' {
			seconds = seconds[1 : len(seconds)-1]
		}
		n, err := strconv.ParseUint(seconds, 10, 64)
		if !ok || !deltaSeconds.MatchString(seconds) || err != nil || n == 0 {
			return false
		}
	}
	return count == 1
}

func reviewSecurityCookies(headers []evidenceHeader, report *securityReport) {
	for _, h := range headers {
		if h.name != "set-cookie" {
			continue
		}
		cookie, err := http.ParseSetCookie(h.value)
		if err != nil {
			report.Gaps = append(report.Gaps, "invalid Set-Cookie field at line "+strconv.Itoa(h.line))
			continue
		}
		report.Reviewed++
		for _, rule := range []struct {
			applies bool
			id, fix string
		}{
			{!cookie.Secure, "cookie-secure", "Set Secure on cookies that should only travel over HTTPS."},
			{!cookie.HttpOnly, "cookie-httponly", "Set HttpOnly on session cookies that do not need client-side script access."},
			{cookie.SameSite <= http.SameSiteDefaultMode, "cookie-samesite", "Set SameSite explicitly according to the intended cross-site behavior."},
			{strings.HasPrefix(strings.ToLower(cookie.Name), "__host-") && (!cookie.Secure || cookie.Path != "/" || cookie.Domain != ""), "cookie-host-prefix", "A __Host- cookie needs Secure, Path=/, and no Domain attribute."},
		} {
			if rule.applies {
				report.Findings = append(report.Findings, securityFinding{rule.id, h.line, rule.fix})
			}
		}
	}
}
