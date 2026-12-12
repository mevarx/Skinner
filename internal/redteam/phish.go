package redteam

import (
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	reFormAction    = regexp.MustCompile(`(?i)<form[^>]*\baction\s*=\s*["']?([^"'\s>]+)`)
	rePasswordInput = regexp.MustCompile(`(?i)<input[^>]*\btype\s*=\s*["']?password["']?`)
	reHostHeader    = regexp.MustCompile(`(?i)^host:\s*([a-z0-9.\-]+)`)
	reBaseHref      = regexp.MustCompile(`(?i)<base[^>]*\bhref\s*=\s*["']([^"']+)["']`)
	reCanonical     = regexp.MustCompile(`(?i)<link[^>]*\brel\s*=\s*["']canonical["'][^>]*\bhref\s*=\s*["']([^"']+)["']`)
	reCanonicalAlt  = regexp.MustCompile(`(?i)<link[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\brel\s*=\s*["']canonical["']`)
	reOgURL         = regexp.MustCompile(`(?i)<meta[^>]*\bproperty\s*=\s*["']og:url["'][^>]*\bcontent\s*=\s*["']([^"']+)["']`)
	reOgURLAlt      = regexp.MustCompile(`(?i)<meta[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bproperty\s*=\s*["']og:url["']`)
	reHTTPResource  = regexp.MustCompile(`(?i)\b(?:src|href)\s*=\s*["'](http://[^"']+)["']`)
	reLongBlob      = regexp.MustCompile(`\b[A-Za-z0-9+/]{140,}={0,2}\b`)
)

// phishKitMarkers are strings that appear in captured pages produced by known
// relay/phishing kits. A match is evidence, not proof the kit is live.
var phishKitMarkers = []string{"modlishka", "evilginx", "phishlet", "muraena"}

// phishExfilHosts are services commonly used as capture drop points. The
// analyzer never echoes the full URL because those URLs often carry bot tokens.
var phishExfilHosts = []string{
	"api.telegram.org", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
	"hooks.slack.com", "webhook.site", "pastebin.com", "ntfy.sh", "api.pushcut.io",
	"formspree.io", "api.mailgun.net",
}

type formTarget struct {
	host   string
	scheme string
	line   int
}

// AuditPhish reviews captured phishing artifacts offline: proxy-kit
// fingerprints, cross-origin credential forms, TLS downgrades, cookie
// passthrough, spoofed cloaking, obfuscated script, and common capture drop
// points. It never fetches the page and never echoes form values, cookies, or
// payload strings. IOCs are limited to hostnames and IPv4 addresses so tokens
// embedded in URLs cannot leak into a report.
func AuditPhish(in io.Reader) Report {
	report := Report{Check: "phish", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}

	lowerRaw := strings.ToLower(raw)
	if !strings.Contains(raw, "<") && !strings.Contains(lowerRaw, "http/") &&
		!strings.Contains(lowerRaw, "host:") && !strings.Contains(lowerRaw, "set-cookie:") {
		report.Gaps = []string{"evidence does not contain captured HTML, HTTP headers, or script; supply the reported page source or a proxy capture"}
		finalizeVerdict(&report)
		return report
	}
	report.Reviewed = numberLines(raw)

	pageHosts := make(map[string]struct{})
	domains := make(map[string]struct{})
	ips := make(map[string]struct{})
	var actions []formTarget
	pageHTTPS := false
	passwordLine, kitLine, cookieLine, overrideLine := 0, 0, 0, 0
	exfilLine, cloakLine, obfuscatedLine, passthroughLine, httpResourceLine := 0, 0, 0, 0, 0

	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)

		if strings.HasPrefix(lower, "http/2") {
			pageHTTPS = true
		}
		if m := reHostHeader.FindStringSubmatch(trimmed); m != nil {
			if host := strings.TrimSuffix(strings.ToLower(m[1]), "."); host != "" {
				pageHosts[host] = struct{}{}
			}
		}
		for _, candidate := range []string{
			firstCapture(reBaseHref, trimmed), firstCapture(reCanonical, trimmed),
			firstCapture(reCanonicalAlt, trimmed), firstCapture(reOgURL, trimmed),
			firstCapture(reOgURLAlt, trimmed),
		} {
			if host, scheme := absoluteHost(candidate); host != "" {
				pageHosts[host] = struct{}{}
				if scheme == "https" {
					pageHTTPS = true
				}
			}
		}

		if m := reFormAction.FindStringSubmatch(trimmed); m != nil {
			if host, scheme := absoluteHost(m[1]); host != "" {
				actions = append(actions, formTarget{host: host, scheme: scheme, line: lineNum})
			}
		}
		if passwordLine == 0 && rePasswordInput.MatchString(trimmed) {
			passwordLine = lineNum
		}
		if m := reHTTPResource.FindStringSubmatch(trimmed); m != nil && httpResourceLine == 0 {
			httpResourceLine = lineNum
		}

		if kitLine == 0 && containsAny(lower, phishKitMarkers) {
			kitLine = lineNum
		}
		if strings.Contains(lower, "document.cookie") && containsAny(lower, []string{"sendbeacon", "fetch(", "xmlhttprequest", "new image", ".src"}) && cookieLine == 0 {
			cookieLine = lineNum
		}
		if strings.Contains(lower, "fetch") && strings.Contains(lower, "=") && strings.Contains(lower, "function") && overrideLine == 0 {
			overrideLine = lineNum
		}
		if exfilLine == 0 && containsAny(lower, phishExfilHosts) {
			exfilLine = lineNum
		}
		if strings.Contains(lower, "set-cookie:") && passthroughLine == 0 {
			if !strings.Contains(lower, "secure") || !strings.Contains(lower, "httponly") || strings.Contains(lower, "domain=.") {
				passthroughLine = lineNum
			}
		}
		if cloakLine == 0 {
			if strings.Contains(lower, "navigator.useragent") && containsAny(lower, []string{"bot", "crawl", "spider", "headless", "curl", "wget"}) {
				cloakLine = lineNum
			} else if strings.Contains(lower, "document.referrer") && containsAny(lower, []string{"google", "bing", "facebook"}) {
				cloakLine = lineNum
			}
		}
		if obfuscatedLine == 0 && (containsAny(lower, []string{"eval(", "atob(", "fromcharcode", "unescape("}) || reLongBlob.MatchString(trimmed)) {
			obfuscatedLine = lineNum
		}

		for _, candidate := range reDomain.FindAllString(lower, -1) {
			domains[strings.ToLower(candidate)] = struct{}{}
		}
		for _, candidate := range reIPv4.FindAllString(trimmed, -1) {
			if addr, err := netip.ParseAddr(candidate); err == nil && addr.Is4() {
				ips[addr.String()] = struct{}{}
			}
		}
	}

	if line := firstPositive(kitLine, overrideLine, cookieLine); line > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-proxy-signature", Line: line, Severity: "critical",
			Phase: "credential-access", Technique: "T1557",
			Remediation: "Treat the page as an adversary-in-the-middle relay: block the hosting domain, preserve the artifact for takedown, and force re-authentication for every account that submitted credentials while it was live.",
		})
	}

	credentialLine, crossLine, downgradeLine := 0, 0, 0
	for _, action := range actions {
		if action.scheme == "http" && downgradeLine == 0 {
			downgradeLine = action.line
		}
		if len(pageHosts) == 0 {
			continue
		}
		if _, sameOrigin := pageHosts[action.host]; sameOrigin {
			continue
		}
		if passwordLine > 0 {
			if credentialLine == 0 {
				credentialLine = action.line
			}
		} else if crossLine == 0 {
			crossLine = action.line
		}
	}

	if credentialLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-credential-form", Line: credentialLine, Severity: "critical",
			Phase: "credential-access", Technique: "T1056.003",
			Remediation: "The password form posts to an origin that is not the captured page host. Block the destination, reset submitted credentials, and invalidate sessions created from the page.",
		})
	}
	if crossLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-cross-origin-action", Line: crossLine, Severity: "medium",
			Phase: "exfiltration", Technique: "T1567",
			Remediation: "A form submits to a third-party origin. Block the destination and inspect the capture for other fields the page intended to harvest.",
		})
	}
	if passwordLine > 0 && len(pageHosts) == 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-origin-unverifiable", Line: passwordLine, Severity: "low",
			Phase: "credential-access", Technique: "T1056.003",
			Remediation: "The capture has a password field but no Host header, canonical URL, or og:url, so the page origin cannot be established. Capture the request headers alongside the body.",
		})
	}
	if downgradeLine > 0 || (pageHTTPS && httpResourceLine > 0) {
		line := firstPositive(downgradeLine, httpResourceLine)
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-tls-mismatch", Line: line, Severity: "high",
			Phase: "credential-access", Technique: "T1557",
			Remediation: "Credentials or resources cross an unencrypted hop. Treat anything submitted as exposed, rotate it, and block the plaintext destination.",
		})
	}
	if passthroughLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-cookie-passthrough", Line: passthroughLine, Severity: "high",
			Phase: "credential-access", Technique: "T1539",
			Remediation: "A session cookie is relayed without Secure/HttpOnly or with a broad Domain. Invalidate the sessions, shorten cookie lifetime, and bind sessions to the client.",
		})
	}
	if exfilLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-exfil-channel", Line: exfilLine, Severity: "high",
			Phase: "exfiltration", Technique: "T1567",
			Remediation: "The page drops captured data at a third-party service. Block the service host, request takedown of the endpoint, and check whether the same host appears in other reports.",
		})
	}
	if cloakLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-cloaking", Line: cloakLine, Severity: "medium",
			Phase: "defense-evasion", Technique: "T1027",
			Remediation: "The page varies behavior by user agent or referrer to hide from crawlers. Re-capture with a neutral user agent and no referrer to see the payload it serves to real visitors.",
		})
	}
	if obfuscatedLine > 0 {
		report.Findings = append(report.Findings, Finding{
			Rule: "phish-obfuscated-script", Line: obfuscatedLine, Severity: "medium",
			Phase: "defense-evasion", Technique: "T1027",
			Remediation: "Decode the payload in an isolated analysis environment, record behavior rather than the blob, and add the decoded indicator to detection content.",
		})
	}

	iocs := &IOCSet{Domains: sortedKeys(domains), IPv4: sortedKeys(ips)}
	if len(iocs.Domains)+len(iocs.IPv4) > 0 {
		report.IOCs = iocs
	}

	finalizeVerdict(&report)
	return report
}

func firstCapture(re *regexp.Regexp, s string) string {
	match := re.FindStringSubmatch(s)
	if match == nil {
		return ""
	}
	for _, group := range match[1:] {
		if group != "" {
			return group
		}
	}
	return ""
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}

// absoluteHost returns the normalized host and scheme of an absolute URL. It
// deliberately rejects templates and relative references.
func absoluteHost(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw[:1], "/#?") || strings.Contains(raw, "${") || strings.Contains(raw, "{{") {
		return "", ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", ""
	}
	return strings.ToLower(strings.TrimSuffix(parsed.Hostname(), ".")), parsed.Scheme
}
