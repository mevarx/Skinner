package redteam

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	offense "github.com/mevarx/Skinner/internal/offense"
)

// MaxArsenalFiles bounds the directory walk. The inventory reads directory
// entries only, so the cap is about traversal time, not bytes.
const MaxArsenalFiles = 20000

// arsenalClass is one capability class. A file is assigned to the first class
// whose directory or filename hint matches; later classes do not see it.
type arsenalClass struct {
	rule       string
	label      string
	severity   string
	phase      string
	technique  string
	observable string
	dirs       []string
	names      []string
}

// arsenalClasses maps names and collection folders to ATT&CK techniques and a
// defender-facing observable. It is a detection catalog, not a usage guide:
// nothing here is executable and no command line is produced.
var arsenalClasses = []arsenalClass{
	{
		rule: "arsenal-phishing", label: "phishing and credential-capture tooling",
		severity: "high", phase: "initial-access", technique: "T1566",
		observable: "lookalike domains, cloned login pages, macro documents, and outbound credential posts",
		dirs:       []string{"phishing"},
		names:      []string{"gophish", "evilginx", "modlishka", "kingphisher", "macro", "badodf", "ntlmtheft"},
	},
	{
		rule: "arsenal-credential-dumping", label: "credential-dumping tooling",
		severity: "high", phase: "credential-access", technique: "T1003",
		observable: "LSASS access, minidump or process-dump creation, SAM/NTDS copies, and DPAPI backup-key reads",
		names:      []string{"mimikatz", "sharpdpapi", "keethief", "decryptautologon", "pamlogger", "pamspy", "secretsdump", "pypykatz", "procdump", "nanodump", "lsassy", "gmsadumper", "pylaps", "lazagne"},
	},
	{
		rule: "arsenal-kerberos-ad", label: "Kerberos and AD abuse tooling",
		severity: "high", phase: "credential-access", technique: "T1558",
		observable: "unusual TGT/TGS requests, SPN enumeration, certificate enrollment, and coerced authentication",
		names:      []string{"rubeus", "kerbrute", "krbrelayx", "certipy", "pkinit", "targetedkerberoast", "spoolsample", "petitpotam", "dfscoerce", "printerbug", "ntlmtheft", "responder", "mitm6", "ntlmrelayx", "coercer", "powermad", "pywhisker", "whisker", "badsuccessor", "usernamegenerator", "kirbi", "ccache"},
	},
	{
		rule: "arsenal-token-abuse", label: "access-token and impersonation tooling",
		severity: "high", phase: "privilege-escalation", technique: "T1134",
		observable: "token duplication, named-pipe impersonation, and service accounts running unexpected children",
		dirs:       []string{"tokenexploitation"},
		names:      []string{"incognito", "juicypotato", "rottentomato", "printspoofer", "godpotato", "sweetpotato", "efspotato", "remotepotato", "fullpowers"},
	},
	{
		rule: "arsenal-lateral-movement", label: "remote-execution and lateral-movement tooling",
		severity: "high", phase: "lateral-movement", technique: "T1021",
		observable: "SMB/WinRM/RDP logons from tooling hosts, service creation, and remote process execution",
		dirs:       []string{"lateralmovement"},
		names:      []string{"crackmapexec", "evilwinrm", "impacket", "psexec", "wmiexec", "smbexec", "atexec", "winrmexec", "netexec", "xfreerdp"},
	},
	{
		rule: "arsenal-c2-tunnel", label: "C2 and tunneling tooling",
		severity: "high", phase: "command-and-control", technique: "T1090",
		observable: "long-lived outbound tunnels, HTTP(S) beaconing, and TUN interfaces created by user processes",
		dirs:       []string{"c2agents", "pivoting"},
		names:      []string{"cobalt", "sliver", "empire", "meterpreter", "havoc", "mythic", "beacon", "chisel", "ligolo", "socat", "plink", "proxychains", "frp"},
	},
	{
		rule: "arsenal-reverse-shell", label: "reverse-shell and web-shell tooling",
		severity: "high", phase: "execution", technique: "T1059",
		observable: "shell processes with a network socket parent, web-server child processes, and inbound loopback listeners",
		dirs:       []string{"reverseshells"},
		names:      []string{"reverseshell", "revshell", "shellphp", "shellaspx", "shelljsp", "pentestmonkey", "powercat", "netcat", "mssqlshell", "demontime", "forwardshell", "jwtforwardshell", "webshells"},
	},
	{
		rule: "arsenal-privilege-escalation", label: "local privilege-escalation tooling",
		severity: "medium", phase: "privilege-escalation", technique: "T1068",
		observable: "enumeration scripts reading service, scheduled-task, and permission metadata before a SYSTEM child",
		names:      []string{"linpeas", "winpeas", "powerup", "privesccheck", "unixprivesc", "pspy", "seatbelt", "runascs", "setacl"},
	},
	{
		rule: "arsenal-password-attack", label: "password-cracking and spraying tooling",
		severity: "medium", phase: "credential-access", technique: "T1110",
		observable: "high-rate authentication failures, spray patterns across many accounts, and GPU workloads on operator hosts",
		names:      []string{"hashcat", "johntheripper", "hydra", "medusa", "maskprocessor", "kwprocessor", "passwordlist", "wordlist", "rockyou"},
	},
	{
		rule: "arsenal-ad-discovery", label: "AD and host discovery tooling",
		severity: "medium", phase: "discovery", technique: "T1087.002",
		observable: "LDAP enumeration bursts, BloodHound collection, and directory queries from non-admin workstations",
		dirs:       []string{"ad"},
		names:      []string{"powerview", "sharphound", "bloodhound", "adfind", "group3r", "gpoowned", "sharpgpo", "sysinternals"},
	},
	{
		rule: "arsenal-scanning", label: "network and web scanning tooling",
		severity: "medium", phase: "reconnaissance", technique: "T1595",
		observable: "port-scan fan-out, directory brute-force bursts, and scanner user-agents in web logs",
		dirs:       []string{"enumeration", "publicattacksurfaceenumeration"},
		names:      []string{"nmap", "masscan", "rustscan", "zmap", "nikto", "dirsearch", "gobuster", "ffuf", "feroxbuster", "dirb", "joomscan", "portscan", "initialscan", "pinghost", "smbenumeration", "uncommonwinports", "checkdisabledfunc", "dirbuster", "wpscan"},
	},
}

// arsenalKnownTool is the catch-all for an artifact that matches the catalog's
// tool list but no capability class.
var arsenalKnownTool = arsenalClass{
	rule: "arsenal-known-tool", label: "known offensive tooling",
	severity: "low", phase: "resource-development", technique: "T1587.001",
	observable: "tool artifacts staged in the workspace; presence alone does not prove deployment",
}

type arsenalHit struct {
	count    int
	examples []string
}

// addExample keeps the five shortest paths, which are the most readable
// evidence: a top-level tool beats a nested library file.
func (h *arsenalHit) addExample(rel string) {
	shorter := func(a, b string) bool {
		if len(a) != len(b) {
			return len(a) < len(b)
		}
		return a < b
	}
	if len(h.examples) < 5 {
		h.examples = append(h.examples, rel)
	} else if shorter(rel, h.examples[len(h.examples)-1]) {
		h.examples[len(h.examples)-1] = rel
	} else {
		return
	}
	sort.Slice(h.examples, func(i, j int) bool { return shorter(h.examples[i], h.examples[j]) })
}

// arsenalIgnoredExtensions are documentation, source, and asset files. They
// are counted as reviewed but never classified, so a README next to a tool does
// not become evidence that the tool is staged.
var arsenalIgnoredExtensions = map[string]struct{}{
	".md": {}, ".h": {}, ".c": {}, ".cpp": {}, ".hpp": {}, ".cs": {}, ".go": {},
	".json": {}, ".yml": {}, ".yaml": {}, ".xml": {}, ".rels": {}, ".keymap": {},
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".svg": {}, ".ico": {},
	".html": {}, ".htm": {}, ".css": {}, ".pdf": {}, ".chm": {}, ".lock": {},
	".cfg": {}, ".ini": {}, ".toml": {}, ".nix": {},
}

// arsenalIgnoredStems are extensionless repository files, not tools.
var arsenalIgnoredStems = map[string]struct{}{
	"license": {}, "notice": {}, "readme": {}, "changelog": {},
	"contributing": {}, "makefile": {}, "dockerfile": {}, "__init__": {},
	"setup": {}, "gemfile": {}, "tox": {}, "requirements": {}, "changes": {},
	"pyproject": {}, "manifest": {},
}

// AuditArsenal inventories a local tool collection without executing, reading,
// unpacking, or fetching anything. It walks directory entries, classifies each
// file by name and collection folder, and reports capability classes with an
// ATT&CK technique and a defender observable. Tool presence is capability, not
// proof of use.
func AuditArsenal(dir string) Report {
	report := Report{Check: "arsenal", Findings: []Finding{}}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		report.Gaps = []string{"path is not a readable directory"}
		finalizeVerdict(&report)
		return report
	}

	var paths []string
	truncated := false
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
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
		if len(paths) >= MaxArsenalFiles {
			truncated = true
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
	if truncated {
		report.Gaps = []string{"directory exceeds the file cap; inventory is partial"}
	}
	sort.Strings(paths)

	known := catalogTokens()
	hits := make(map[string]*arsenalHit)
	classes := make(map[string]arsenalClass)
	for _, p := range paths {
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		base := filepath.Base(p)
		ext := strings.ToLower(filepath.Ext(base))
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		relNorm := normalizeArsenalName(rel)
		norm := normalizeArsenalName(stem)
		stemMatch := matchesCatalog(norm, known)
		catalogMatch := stemMatch || matchesCatalog(relNorm, known)

		// Documentation, build, and asset files never count on their own; a
		// file counts only when its stem names a tool (for example a staged
		// "mimikatz.txt"), not merely because it sits in a tool folder.
		if _, ignored := arsenalIgnoredExtensions[ext]; ignored && !stemMatch {
			continue
		}
		if strings.HasPrefix(base, ".") {
			continue
		}
		if _, ignored := arsenalIgnoredStems[strings.ToLower(stem)]; ignored && !stemMatch {
			continue
		}
		class, ok := classifyArsenal(rel)
		if !ok {
			if !catalogMatch {
				continue
			}
			class = arsenalKnownTool
		}
		hit := hits[class.rule]
		if hit == nil {
			hit = &arsenalHit{}
			hits[class.rule] = hit
			classes[class.rule] = class
		}
		hit.count++
		hit.addExample(rel)
	}

	rules := make([]string, 0, len(hits))
	for rule := range hits {
		rules = append(rules, rule)
	}
	sort.Strings(rules)
	for _, rule := range rules {
		hit := hits[rule]
		class := classes[rule]
		remediation := strings.Join(hit.examples, ", ") + " — " + class.label + ". Defender observable: " + class.observable + "."
		report.Findings = append(report.Findings, Finding{
			Rule: rule, Severity: class.severity, Phase: class.phase,
			Technique: class.technique, Remediation: remediation,
		})
	}
	report.Reviewed = len(paths)
	finalizeVerdict(&report)
	return report
}

func classifyArsenal(rel string) (arsenalClass, bool) {
	segments := make(map[string]struct{})
	for _, part := range strings.Split(strings.ToLower(rel), "/") {
		segments[normalizeArsenalName(part)] = struct{}{}
	}
	relNorm := normalizeArsenalName(rel)
	for _, class := range arsenalClasses {
		for _, dir := range class.dirs {
			if _, ok := segments[dir]; ok {
				return class, true
			}
		}
		for _, name := range class.names {
			if strings.Contains(relNorm, name) {
				return class, true
			}
		}
	}
	return arsenalClass{}, false
}

// catalogTokens normalizes the Go tool catalog into match tokens. It is what
// connects the collection's public tool list to the capability classes.
func catalogTokens() []string {
	seen := make(map[string]struct{})
	var tokens []string
	for _, tool := range offense.Tools() {
		for _, part := range strings.FieldsFunc(strings.ToLower(tool.Name), func(r rune) bool {
			return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
		}) {
			if len(part) < 5 {
				continue
			}
			if _, ok := seen[part]; ok {
				continue
			}
			seen[part] = struct{}{}
			tokens = append(tokens, part)
		}
	}
	sort.Strings(tokens)
	return tokens
}

func matchesCatalog(norm string, tokens []string) bool {
	if len(norm) < 5 {
		return false
	}
	for _, token := range tokens {
		if strings.Contains(norm, token) || strings.Contains(token, norm) {
			return true
		}
	}
	return false
}

// normalizeArsenalName lowercases and keeps only ASCII letters and digits so
// "SharpHound.exe", "sharphound", and "sharp-hound" collapse to one token.
func normalizeArsenalName(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
