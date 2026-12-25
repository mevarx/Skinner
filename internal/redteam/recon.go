package redteam

import (
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	reIPv4       = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	reCIDR       = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}\b`)
	reIPv6       = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:%[0-9a-z_.-]+)?`)
	reIPv6Port   = regexp.MustCompile(`(?i)\[[0-9a-f:.]+\]:[0-9]{1,5}\b`)
	reURL        = regexp.MustCompile(`\bhttps?://[^\s"'<>]+`)
	reDomain     = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|cloud|internal|local|lan|corp|test|invalid|edu|gov|info|biz|xyz|sh|ai|co|uk|de|fr|nl|eu|us|ca|au|jp|cn|ru|br|it|es|me|tv|cc|site|online|tech|store|top|club|live)\b`)
	reEmail      = regexp.MustCompile(`\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b`)
	reSHA256     = regexp.MustCompile(`\b[a-fA-F0-9]{64}\b`)
	reJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	reAWSKey     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	rePrivateKey = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ ){0,2}PRIVATE KEY(?: BLOCK)?-----`)
	reBasicAuth  = regexp.MustCompile(`\bhttps?://[^\s/:@]+:[^\s/@]+@`)
	reAuthHeader = regexp.MustCompile(`(?i)\bauthorization\s*:\s*(?:basic|bearer)\s+\S+`)
	reTechHeader = regexp.MustCompile(`(?i)(?:^|[;\s])(?:server|x-powered-by|via|x-aspnet-version|x-generator)\s*:`)
	reNamedPort  = regexp.MustCompile(`\b(?:[a-z0-9-]+\.)+[a-z]{2,}:[0-9]{1,5}\b`)
	reIPPort     = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}\b`)
	reLocalhost  = regexp.MustCompile(`\blocalhost:[0-9]{1,5}\b`)
)

var adminMarkers = []string{"/admin", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/adminer", "/manager/html", "/cpanel", "/webadmin", "/console"}
var devMarkers = []string{"/.git/", "/.svn/", "/.hg/", "/.env", "/swagger", "/swagger-ui", "/openapi", "/api-docs", "/graphql", "/debug", "/actuator", "/server-status", "/phpinfo", "/backup"}
var cloudMetadataMarkers = []string{
	"169.254.169.254", "169.254.170.2", "100.100.100.200",
	"metadata.google.internal", "metadata.goog", "fd00:ec2::254",
}

// Recon performs passive attack-surface extraction over captured text or JSONL
// evidence: hosts, URLs, ports, domains, hashes, and high-signal exposures. It
// never touches the network and never echoes secret material it detects.
func Recon(in io.Reader) Report {
	report := Report{Check: "recon", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}

	ips := make(map[string]struct{})
	ipv6s := make(map[string]struct{})
	cidrs := make(map[string]struct{})
	domains := make(map[string]struct{})
	urls := make(map[string]struct{})
	ports := make(map[string]struct{})
	emails := make(map[string]struct{})
	hashes := make(map[string]struct{})

	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		lineNum := idx + 1
		report.Reviewed++
		lower := strings.ToLower(line)

		for _, candidate := range reCIDR.FindAllString(line, -1) {
			cidrs[candidate] = struct{}{}
		}
		for _, candidate := range reIPv4.FindAllString(line, -1) {
			addr, err := netip.ParseAddr(candidate)
			if err != nil || !addr.Is4() {
				continue
			}
			ips[addr.String()] = struct{}{}
			if addr.IsPrivate() {
				report.flagOnce("recon-internal-address", lineNum, "medium", "discovery", "T1016",
					"Map the reachable internal segments and confirm which of them are in scope for the offline lab.")
			}
		}
		for _, candidate := range reIPv6.FindAllString(line, -1) {
			addr, err := netip.ParseAddr(candidate)
			if err != nil || !addr.Is6() || addr.Is4In6() || addr.IsUnspecified() {
				continue
			}
			ipv6s[addr.String()] = struct{}{}
			if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLoopback() {
				report.flagOnce("recon-internal-address", lineNum, "medium", "discovery", "T1016",
					"Map the reachable internal segments and confirm which of them are in scope for the offline lab.")
			}
		}
		for _, candidate := range reURL.FindAllString(line, -1) {
			cleaned := strings.TrimRight(candidate, ".,;)]}\"'")
			if parsed, perr := url.Parse(cleaned); perr == nil {
				if port := parsed.Port(); validPort(port) {
					ports[port] = struct{}{}
				}
				if parsed.User != nil {
					// Never persist cleartext credentials, even inside a URL.
					parsed.User = nil
					cleaned = parsed.String()
				}
			}
			urls[cleaned] = struct{}{}
		}
		for _, candidate := range reDomain.FindAllString(line, -1) {
			domains[strings.ToLower(candidate)] = struct{}{}
		}
		for _, candidate := range reEmail.FindAllString(reURL.ReplaceAllString(line, " "), -1) {
			emails[strings.ToLower(candidate)] = struct{}{}
		}
		for _, candidate := range reSHA256.FindAllString(line, -1) {
			hashes[strings.ToLower(candidate)] = struct{}{}
		}
		for _, candidate := range reNamedPort.FindAllString(line, -1) {
			addPort(candidate, ports)
		}
		for _, candidate := range reIPPort.FindAllString(line, -1) {
			addPort(candidate, ports)
		}
		for _, candidate := range reIPv6Port.FindAllString(line, -1) {
			addPort(candidate, ports)
		}
		for _, candidate := range reLocalhost.FindAllString(line, -1) {
			addPort(candidate, ports)
		}

		if reBasicAuth.MatchString(line) {
			report.flagOnce("recon-cleartext-credential", lineNum, "critical", "credential-access", "T1552.001",
				"Record only the credential class and source location; rotate the pair before any replay and never copy the value into notes.")
		}
		if containsAny(lower, cloudMetadataMarkers) {
			report.flagOnce("recon-cloud-metadata", lineNum, "high", "credential-access", "T1552.005",
				"Test metadata reachability only from a lab workload; capture the credential class and scope, never the token value.")
		}
		if reAWSKey.MatchString(line) || reJWT.MatchString(line) || rePrivateKey.MatchString(line) || reAuthHeader.MatchString(line) {
			report.flagOnce("recon-secret-material", lineNum, "critical", "credential-access", "T1552.001",
				"Treat the material as burned: note the secret class and location only, rotate it, and check for reuse.")
		}
		if containsAny(lower, adminMarkers) {
			report.flagOnce("recon-admin-surface", lineNum, "high", "discovery", "T1083",
				"Enumerate the admin paths and record auth behavior; test default credentials only in the lab.")
		}
		if containsAny(lower, devMarkers) {
			report.flagOnce("recon-dev-endpoint", lineNum, "medium", "discovery", "T1083",
				"Pull the exposed dev artifact from a lab mirror and diff it for routes, keys, and build metadata.")
		}
		if reTechHeader.MatchString(line) {
			report.flagOnce("recon-tech-disclosure", lineNum, "low", "reconnaissance", "T1592.002",
				"Fingerprint the disclosed stack and match versions against offline CVE data before planning probes.")
		}
	}

	iocs := &IOCSet{
		IPv4:    sortedKeys(ips),
		IPv6:    sortedKeys(ipv6s),
		CIDRs:   sortedKeys(cidrs),
		Domains: sortedKeys(domains),
		URLs:    sortedKeys(urls),
		Ports:   sortedKeys(ports),
		Emails:  sortedKeys(emails),
		SHA256:  sortedKeys(hashes),
	}
	if len(iocs.IPv4)+len(iocs.IPv6)+len(iocs.CIDRs)+len(iocs.Domains)+len(iocs.URLs)+len(iocs.Ports)+len(iocs.Emails)+len(iocs.SHA256) > 0 {
		report.IOCs = iocs
	}

	finalizeVerdict(&report)
	return report
}

func containsAny(haystack string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

func addPort(hostPort string, into map[string]struct{}) {
	idx := strings.LastIndex(hostPort, ":")
	if idx < 0 || idx == len(hostPort)-1 {
		return
	}
	if port := strings.TrimSpace(hostPort[idx+1:]); validPort(port) {
		into[port] = struct{}{}
	}
}

func validPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}
