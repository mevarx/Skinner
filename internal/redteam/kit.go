package redteam

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Bounds for the kit profiler. A suspect tree is untrusted input, so the walk
// is capped by file count, per-file size, and total bytes read.
const (
	MaxKitFiles      = 4000
	MaxKitFileBytes  = 512 << 10
	MaxKitTotalBytes = 8 << 20
)

// kitMarker is one capability signature. Needle is matched case-insensitively
// against file content; the report carries the file and line, never the code.
type kitMarker struct {
	rule      string
	needle    string
	technique string
	severity  string
	guidance  string
}

var kitMarkers = []kitMarker{
	{"kit-relay", "singlehostreverseproxy", "T1557", "high", "HTTP reverse proxy in the tree: this is the transport a credential relay needs. Treat any deployed instance as an adversary-in-the-middle."},
	{"kit-cookie-passthrough", "addcookie", "T1539", "high", "Cookies are forwarded between client and origin, so a captured session can be replayed without cracking anything."},
	{"kit-form-capture", "parseform", "T1056.003", "high", "Submitted form fields are read, which is how a relay copies credentials as they are typed."},
	{"kit-script-injection", "<script", "T1056.003", "medium", "Script is embedded into proxied pages; diff the injected content against the origin to find the capture hook."},
	{"kit-tls-skip", "insecureskipverify", "T1557", "medium", "Certificate verification is disabled, letting the tree front an origin with an untrusted certificate."},
	{"kit-obfuscation", "base64.stdencoding", "T1027", "medium", "Base64 is decoded at runtime; embedded blobs are likely packed assets or injected script."},
	{"kit-tracking", "trackingcookie", "T1539", "low", "A tracking cookie ties a visitor to a captured session."},
	{"kit-cert-generation", "generatecert", "T1587.001", "medium", "The tree can mint its own certificate, which is how a relay serves HTTPS without the origin's key."},
}

var (
	reKitIPv4 = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b`)
	reKitURL  = regexp.MustCompile(`https?://[^\s"'<>)\]}]+`)
)

// kitNoiseHosts are documentation, registry, and badge hosts that appear in
// every repository and are not indicators of anything.
var kitNoiseHosts = []string{
	"github.com", "gitlab.com", "githubusercontent.com", "golang.org", "google.golang.org",
	"gopkg.in", "pkg.go.dev", "go.dev", "shields.io", "badgen.net", "travis-ci",
	"goreportcard.com", "codecov.io", "circleci.com", "opensource.org", "apache.org",
	"gnu.org", "example.com", "localhost", "127.0.0.1", "iana.org",
}

func isKitNoiseURL(raw string) bool {
	if strings.Contains(raw, "%") {
		return true // format string, not a destination
	}
	lower := strings.ToLower(raw)
	for _, host := range kitNoiseHosts {
		if strings.Contains(lower, host) {
			return true
		}
	}
	return false
}

func collectKitIOCs(ips, urls map[string]struct{}, content string) {
	for _, ip := range reKitIPv4.FindAllString(content, -1) {
		if isReservedIPv4(ip) {
			continue
		}
		ips[ip] = struct{}{}
	}
	for _, u := range reKitURL.FindAllString(content, -1) {
		u = strings.TrimRight(u, ".,);]}\"'")
		if isKitNoiseURL(u) {
			continue
		}
		urls[u] = struct{}{}
	}
}

// isReservedIPv4 drops loopback, private, link-local, and multicast ranges:
// they appear in every repository and never indicate a deployment.
func isReservedIPv4(ip string) bool {
	octets := strings.Split(ip, ".")
	if len(octets) != 4 {
		return true
	}
	first, err1 := strconv.Atoi(octets[0])
	second, err2 := strconv.Atoi(octets[1])
	if err1 != nil || err2 != nil {
		return true
	}
	switch {
	case first == 0, first == 10, first == 127, first >= 224:
		return true
	case first == 169 && second == 254:
		return true
	case first == 172 && second >= 16 && second <= 31:
		return true
	case first == 192 && second == 168:
		return true
	}
	return false
}

// AuditKit profiles a suspect source tree without building, running, or
// fetching anything. It reports capability signatures with file and line, plus
// embedded IP and URL indicators, so a defender can recognize a deployed
// instance and an operator can bound what a capture proves. It never executes
// the tree, never loads a binary, and never opens a socket.
func AuditKit(dir string) Report {
	return auditKit(dir, MaxKitFiles, MaxKitTotalBytes)
}

func auditKit(dir string, maxFiles int, maxTotalBytes int64) Report {
	report := Report{Check: "kit", Findings: []Finding{}}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		report.Gaps = []string{"path is not a readable directory"}
		finalizeVerdict(&report)
		return report
	}

	var paths []string
	truncatedFiles := false
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow links out of the profiled tree
		}
		if d.IsDir() {
			if p != dir {
				switch d.Name() {
				case ".git", "node_modules", "vendor":
					return filepath.SkipDir
				}
			}
			return nil
		}
		if len(paths) >= maxFiles {
			truncatedFiles = true
			return fs.SkipAll
		}
		paths = append(paths, p)
		return nil
	})
	if len(paths) == 0 {
		report.Gaps = []string{"directory contains no readable files"}
		finalizeVerdict(&report)
		return report
	}
	if truncatedFiles {
		report.Gaps = append(report.Gaps, "directory exceeds the file cap; kit profile is partial")
	}
	sort.Strings(paths)

	ips := make(map[string]struct{})
	urls := make(map[string]struct{})
	hasGoMod := false
	var read int64
	scanned := 0

	for _, p := range paths {
		if read >= maxTotalBytes {
			report.Gaps = append(report.Gaps, "file content exceeds the total read cap; kit profile is partial")
			break
		}
		stat, err := os.Lstat(p)
		if err != nil || !stat.Mode().IsRegular() || stat.Size() > MaxKitFileBytes {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, MaxKitFileBytes+1))
		_ = f.Close()
		if err != nil || len(data) > MaxKitFileBytes || bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		read += int64(len(data))
		scanned++
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		if filepath.Base(p) == "go.mod" {
			hasGoMod = true
		}
		lower := strings.ToLower(string(data))
		for _, m := range kitMarkers {
			idx := strings.Index(lower, m.needle)
			if idx < 0 {
				continue
			}
			line := 1 + strings.Count(lower[:idx], "\n")
			report.flagOnce(m.rule, line, m.severity, "resource-development", m.technique, rel+":"+strconv.Itoa(line)+" — "+m.guidance)
		}
		collectKitIOCs(ips, urls, string(data))
	}
	if hasGoMod {
		report.flagOnce("kit-build-go", 0, "info", "resource-development", "T1587.001", "go.mod present — compiles to a single static binary with no installer; verify provenance before trusting the artifact.")
	}
	report.Reviewed = scanned
	if len(ips) > 0 || len(urls) > 0 {
		report.IOCs = &IOCSet{IPv4: sortedKeys(ips), URLs: sortedKeys(urls)}
	}
	finalizeVerdict(&report)
	return report
}
