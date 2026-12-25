package redteam

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// CodeScanReport is the offline source prefilter derived from Decepticon's
// sandbox-scanner. It ranks files by source-to-sink shape and never includes a
// source snippet, a matched value, or a secret.
type CodeScanReport struct {
	Check    string    `json:"check"`
	Verdict  string    `json:"verdict"`
	Root     string    `json:"root"`
	Reviewed int       `json:"reviewed"`
	Hits     []CodeHit `json:"hits"`
	Findings []Finding `json:"findings"`
	TTPs     []string  `json:"ttps,omitempty"`
	Gaps     []string  `json:"gaps,omitempty"`
	Notes    []string  `json:"notes,omitempty"`
}

// CodeHit is one ranked source file location. Path is workspace-relative.
type CodeHit struct {
	Path       string   `json:"path"`
	Line       int      `json:"line"`
	Sink       string   `json:"sink"`
	Sources    []string `json:"sources,omitempty"`
	SourceLine int      `json:"source_line,omitempty"`
	Score      float64  `json:"score"`
}

// CodeScanOptions bounds a scan. Zero values select the defaults.
type CodeScanOptions struct {
	Extensions string
	MaxFiles   int
	MaxHits    int
}

const (
	defaultCodeScanFiles = 2000
	maxCodeScanFiles     = 10000
	defaultCodeScanHits  = 200
	maxCodeScanHits      = 1000
	maxCodeFileBytes     = 512 << 10

	codeSourceWindowLines = 40
	codeSourceNearLines   = 10
)

var codeDefaultExtensions = map[string]bool{
	".py": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true,
	".go": true, ".rs": true, ".java": true, ".kt": true, ".php": true,
	".rb": true, ".c": true, ".cc": true, ".cpp": true, ".h": true,
	".hpp": true, ".cs": true, ".sol": true, ".swift": true, ".m": true,
	".mm": true, ".sh": true,
}

var codeNoiseDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true,
	"fixtures": true, "vendor": true, "node_modules": true, "dist": true,
	"build": true, "__pycache__": true, "target": true, ".git": true,
	"site-packages": true, "third_party": true,
}

var codeHotDirs = map[string]bool{
	"routes": true, "views": true, "handlers": true, "controllers": true,
	"api": true, "endpoints": true, "resolvers": true, "server": true,
	"backend": true, "auth": true, "login": true, "admin": true,
}

// codeBraceExtensions use brace-delimited blocks, so a source and sink are
// attributed to the same block path only when one scope encloses the other.
var codeBraceExtensions = map[string]bool{
	".go": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true,
	".rs": true, ".java": true, ".kt": true, ".php": true, ".c": true,
	".cc": true, ".cpp": true, ".h": true, ".hpp": true, ".cs": true,
	".sol": true, ".swift": true, ".m": true, ".mm": true,
}

type codeSourcePattern struct {
	key string
	re  *regexp.Regexp
}

type codeSinkPattern struct {
	key         string
	re          *regexp.Regexp
	weight      float64
	technique   string
	phase       string
	remediation string
}

var codeSourcePatterns = []codeSourcePattern{
	{"http_param", regexp.MustCompile(`\b(request\.(args|form|values|json|data|GET|POST|body|params|query|cookies)|req\.(body|params|query|cookies|headers)|\$_(GET|POST|REQUEST|COOKIE|SERVER)|params\[|query_params|HttpServletRequest)\b`)},
	{"env", regexp.MustCompile(`\b(os\.environ|getenv|System\.getenv|process\.env)\b`)},
	{"cli", regexp.MustCompile(`\b(sys\.argv|os\.args|Process\.argv|argv\[)\b`)},
	{"stdin", regexp.MustCompile(`\b(sys\.stdin|input\(|readLine|fgets)\b`)},
	{"file_read", regexp.MustCompile(`\b(open\(|read_text|readFileSync|ioutil\.ReadFile|fs\.readFile)\b`)},
	{"network", regexp.MustCompile(`\b(recv|recvfrom|socket\.recv|ws\.onmessage)\b`)},
}

var codeSinkPatterns = []codeSinkPattern{
	{
		key: "code_exec", re: regexp.MustCompile(`\b(eval|exec|Function\(|setTimeout\(\s*['\"]|new\s+Function)\b`), weight: 0.70,
		technique: "T1059", phase: "execution",
		remediation: "Treat the path as a code-execution candidate; confirm whether a reachable source controls the input and prove it only in the disposable sandbox.",
	},
	{
		key: "os_exec", re: regexp.MustCompile(`\b(os\.system|os\.popen|subprocess\.(call|run|Popen|check_output)|Runtime\.getRuntime\(\)\.exec|shell_exec|passthru|proc_open|child_process\.exec|execSync|spawn)\b`), weight: 0.85,
		technique: "T1059", phase: "execution",
		remediation: "Treat the path as a command-execution candidate; verify argument sources, privilege, and a negative control before any finding.",
	},
	{
		key: "sql", re: regexp.MustCompile(`(?i)(?:execute|executemany|query|raw)\s*\(\s*(?:f?['"][^'"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|UNION|DROP)\b)|cursor\.execute\s*\([^)]*%\s*|['"]SELECT\s+.+\s+FROM\s+.+['"]\s*\+\s*`), weight: 0.80,
		technique: "T1190", phase: "impact",
		remediation: "Test parameterization and authorization on the same query path; a query-shaped sink is not proof of injection.",
	},
	{
		key: "ssrf", re: regexp.MustCompile(`\b(requests\.(get|post|put|delete|head|request)|urllib\.request\.urlopen|urlopen\(|http\.Get|axios\.(get|post)|fetch\(|HttpClient|curl_exec)\b`), weight: 0.55,
		technique: "T1190", phase: "impact",
		remediation: "Check whether a user-controlled URL reaches the client and whether egress is constrained; prove only against a local fixture.",
	},
	{
		key: "deserialize", re: regexp.MustCompile(`\b(pickle\.loads|marshal\.loads|yaml\.load|ObjectInputStream|unserialize|Marshal\.load|deserialize)\b`), weight: 0.90,
		technique: "T1190", phase: "impact",
		remediation: "Prioritize unsafe deserialization; establish whether the input is attacker-controlled and demonstrate the gadget chain only in the sandbox.",
	},
	{
		key: "xss", re: regexp.MustCompile(`\b(innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|v-html|\.html\(|Markup\(|mark_safe|render_template_string)\b`), weight: 0.65,
		technique: "T1059.007", phase: "execution",
		remediation: "Check output encoding and trust boundaries; a DOM sink alone is not a finding.",
	},
	{
		key: "path", re: regexp.MustCompile(`\b(open\s*\([^,)]*\+|os\.path\.join\s*\([^,)]*request|fs\.readFile\s*\([^,)]*req\.|send_file\s*\([^)]*request)\b`), weight: 0.70,
		technique: "T1005", phase: "collection",
		remediation: "Check path canonicalization and authorization; reproduce with a harmless local fixture, never a live file.",
	},
	{
		key: "ssti", re: regexp.MustCompile(`\b(render_template_string|Template\(|Jinja2Templates|Handlebars\.compile)\b`), weight: 0.70,
		technique: "T1190", phase: "impact",
		remediation: "Check whether a user-controlled template reaches the renderer; use a local template fixture for proof.",
	},
	{
		key: "crypto", re: regexp.MustCompile(`\b(MD5|SHA1|DES|RC4|ECB|PKCS1|math\.random|Math\.random|rand\(\))\b`), weight: 0.35,
		technique: "T1600", phase: "impact",
		remediation: "Treat as weak-crypto context, not a vulnerability; establish the protected asset and a concrete attack before reporting.",
	},
	{
		key: "auth", re: regexp.MustCompile(`\b(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify|check_hostname\s*=\s*False)\b`), weight: 0.60,
		technique: "T1552", phase: "credential-access",
		remediation: "Check the effective TLS/identity policy and prove the bypass against a local fixture; do not send traffic to a live target.",
	},
	{
		key: "secret_hardcode", re: regexp.MustCompile(`(?i)\b(api[_-]?key|secret[_-]?key|password|token|private[_-]?key)\s*[=:]\s*['"][A-Za-z0-9+/_\-]{16,}['"]`), weight: 0.75,
		technique: "T1552.001", phase: "credential-access",
		remediation: "Remove the value, rotate the credential, and keep only the class and location; never reproduce it in the report.",
	},
	{
		key: "xxe", re: regexp.MustCompile(`(?i)(?:etree\.parse|etree\.fromstring|etree\.iterparse|xml\.sax\.parse|xml\.sax\.parseString|xml\.dom\.minidom\.parse|xml\.dom\.minidom\.parseString|DocumentBuilderFactory|SAXParserFactory|XMLReader|XMLInputFactory|TransformerFactory|simplexml_load_string|simplexml_load_file|DOMDocument\b.*loadXML|SimpleXMLElement)`), weight: 0.75,
		technique: "T1190", phase: "impact",
		remediation: "Check external-entity resolution and use a local XML fixture for proof; never resolve an external entity.",
	},
}

// ScanSourceTree ranks source files offline by source-to-sink shape. It reads
// bounded files, skips noise directories and symlinks, and never returns a
// snippet or matched value. Root is not echoed into hit paths.
func ScanSourceTree(root string, opts CodeScanOptions) CodeScanReport {
	report := CodeScanReport{
		Check: "codescan", Root: filepath.ToSlash(filepath.Clean(root)),
		Hits: []CodeHit{}, Findings: []Finding{},
	}
	if strings.TrimSpace(root) == "" {
		report.Gaps = []string{"codescan needs a source-tree path"}
		report.Verdict = "incomplete"
		return report
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		report.Gaps = []string{"codescan root is not a readable directory"}
		report.Verdict = "incomplete"
		return report
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultCodeScanFiles
	}
	if maxFiles > maxCodeScanFiles {
		maxFiles = maxCodeScanFiles
	}
	maxHits := opts.MaxHits
	if maxHits <= 0 {
		maxHits = defaultCodeScanHits
	}
	if maxHits > maxCodeScanHits {
		maxHits = maxCodeScanHits
	}
	exts := codeExtensions(opts.Extensions)

	files, truncated := codeWalk(root, exts, maxFiles)
	report.Reviewed = len(files)
	if truncated {
		report.Notes = append(report.Notes, "file list stopped at the configured limit; results are partial")
	}
	if len(files) == 0 {
		report.Notes = append(report.Notes, "no supported source files found")
	}
	hitLimitHit := false
	for _, path := range files {
		hits := scanCodeFile(root, path)
		for _, hit := range hits {
			if len(report.Hits) >= maxHits {
				hitLimitHit = true
				break
			}
			report.Hits = append(report.Hits, hit)
		}
		if hitLimitHit {
			break
		}
	}
	sort.Slice(report.Hits, func(i, j int) bool {
		if report.Hits[i].Score != report.Hits[j].Score {
			return report.Hits[i].Score > report.Hits[j].Score
		}
		if report.Hits[i].Path != report.Hits[j].Path {
			return report.Hits[i].Path < report.Hits[j].Path
		}
		return report.Hits[i].Line < report.Hits[j].Line
	})
	if hitLimitHit {
		report.Notes = append(report.Notes, "hit list stopped at the configured limit; results are partial")
	}
	seenRule := make(map[string]bool)
	for _, hit := range report.Hits {
		rule := "codescan-" + hit.Sink
		if seenRule[rule] {
			continue
		}
		seenRule[rule] = true
		pattern := codeSinkByKey(hit.Sink)
		report.Findings = append(report.Findings, Finding{
			Rule: rule, Line: hit.Line, Severity: codeSeverity(hit.Score),
			Phase: pattern.phase, Technique: pattern.technique,
			Indicator:   hit.Path + ":" + itoa(hit.Line) + " " + hit.Sink + " score=" + formatScore(hit.Score),
			Remediation: pattern.remediation,
		})
	}
	report.TTPs = collectTTPs(report.Findings)
	report.Notes = append(report.Notes,
		"source prefilter derived from Decepticon sandbox-scanner (offline, no snippets, no matched values)",
		"a source-to-sink shape is a review candidate, not proof; validate reachability and impact before reporting",
	)
	switch {
	case len(report.Gaps) > 0:
		report.Verdict = "incomplete"
	case len(report.Hits) > 0:
		report.Verdict = "actionable"
	default:
		report.Verdict = "clear"
	}
	return report
}

func codeExtensions(raw string) map[string]bool {
	if strings.TrimSpace(raw) == "" {
		return codeDefaultExtensions
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if !strings.HasPrefix(part, ".") {
			part = "." + part
		}
		out[part] = true
	}
	if len(out) == 0 {
		return codeDefaultExtensions
	}
	return out
}

func codeWalk(root string, exts map[string]bool, maxFiles int) ([]string, bool) {
	var files []string
	var walk func(string) bool
	walk = func(dir string) bool {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if len(files) >= maxFiles {
				return true
			}
			path := filepath.Join(dir, entry.Name())
			if entry.IsDir() {
				if codeNoiseDirs[strings.ToLower(entry.Name())] {
					continue
				}
				if walk(path) {
					return true
				}
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if exts[strings.ToLower(filepath.Ext(entry.Name()))] {
				files = append(files, path)
			}
		}
		return false
	}
	truncated := walk(root)
	return files, truncated
}

func scanCodeFile(root, path string) []CodeHit {
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || info.Size() > maxCodeFileBytes {
		return nil
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for i := 0; i < len(bytes) && i < 2048; i++ {
		if bytes[i] == 0 {
			return nil
		}
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil
	}
	rel = filepath.ToSlash(rel)
	hot := codePathHas(rel, codeHotDirs)
	noisy := codePathHas(rel, codeNoiseDirs)
	if strings.EqualFold(filepath.Ext(path), ".go") {
		if hits, ok := scanGoAST(rel, bytes, hot, noisy); ok {
			return hits
		}
	}
	return scanCodeRegex(rel, path, bytes, hot, noisy)
}

type codeScopeKind int

const (
	codeScopeProximity codeScopeKind = iota
	codeScopeBrace
	codeScopePython
)

type codeScopeEvent struct {
	col   int
	scope string
}

// codeScopes resolves a block/function scope key at a byte column on a
// 1-based line. A key is a dot path (for example "1.3") or "root" when a
// language has no block tracking.
type codeScopes struct {
	initial []string
	events  [][]codeScopeEvent
}

func (s codeScopes) at(line, col int) string {
	if line < 1 || line > len(s.initial) {
		return "root"
	}
	key := s.initial[line-1]
	if key == "" {
		key = "root"
	}
	for _, ev := range s.events[line-1] {
		if ev.col > col {
			break
		}
		key = ev.scope
	}
	return key
}

func codeScopeKindFor(ext string) codeScopeKind {
	ext = strings.ToLower(ext)
	if ext == ".py" {
		return codeScopePython
	}
	if codeBraceExtensions[ext] {
		return codeScopeBrace
	}
	return codeScopeProximity
}

func scanCodeRegex(rel, path string, raw []byte, hot, noisy bool) []CodeHit {
	kind := codeScopeKindFor(filepath.Ext(path))
	text := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(text, "\n")
	var scopes codeScopes
	switch kind {
	case codeScopePython:
		scopes = buildPythonScopes(lines)
	case codeScopeBrace:
		scopes = buildBraceScopes(lines)
	default:
		scopes = codeScopes{initial: make([]string, len(lines))}
	}

	var sources []codeSourceOccurrence
	for i, line := range lines {
		lineNo := i + 1
		for _, pattern := range codeSourcePatterns {
			for _, loc := range pattern.re.FindAllStringIndex(line, -1) {
				scope := "root"
				if kind != codeScopeProximity {
					scope = scopes.at(lineNo, loc[0])
				}
				sources = append(sources, codeSourceOccurrence{
					key: pattern.key, line: lineNo, scope: scope,
				})
			}
		}
	}

	sinkCounts := make(map[string]int)
	hitSeen := make(map[string]bool)
	type codeSinkOccurrence struct {
		key       string
		line, col int
	}
	var sinkHits []codeSinkOccurrence
	for i, line := range lines {
		lineNo := i + 1
		for _, pattern := range codeSinkPatterns {
			for _, loc := range pattern.re.FindAllStringIndex(line, -1) {
				sinkCounts[pattern.key]++
				dedup := pattern.key + ":" + itoa(lineNo)
				if hitSeen[dedup] {
					continue
				}
				hitSeen[dedup] = true
				sinkHits = append(sinkHits, codeSinkOccurrence{
					key: pattern.key, line: lineNo, col: loc[0],
				})
			}
		}
	}

	var hits []CodeHit
	for _, hit := range sinkHits {
		pattern := codeSinkByKey(hit.key)
		localSources, sourceLine, sourceBoost := matchCodeSources(kind, scopes, sources, hit.line, hit.col)
		hits = append(hits, CodeHit{
			Path: rel, Line: hit.line, Sink: hit.key,
			Sources: localSources, SourceLine: sourceLine,
			Score: codeScore(pattern.weight, sinkCounts[hit.key], sourceBoost, hot, noisy),
		})
	}
	return hits
}

type codeSourceOccurrence struct {
	key   string
	line  int
	scope string
}

func matchCodeSources(kind codeScopeKind, scopes codeScopes, sources []codeSourceOccurrence, sinkLine, sinkCol int) ([]string, int, float64) {
	if len(sources) == 0 {
		return nil, 0, 0
	}
	sinkScope := "root"
	if kind != codeScopeProximity {
		sinkScope = scopes.at(sinkLine, sinkCol)
	}
	found := make(map[string]bool)
	nearestLine := 0
	nearestDist := -1
	for _, src := range sources {
		dist := absInt(src.line - sinkLine)
		local := false
		if kind == codeScopeProximity {
			local = dist <= codeSourceWindowLines
		} else {
			local = codeScopesOverlap(sinkScope, src.scope)
		}
		if !local {
			continue
		}
		found[src.key] = true
		if nearestDist < 0 || dist < nearestDist || (dist == nearestDist && src.line < nearestLine) {
			nearestDist = dist
			nearestLine = src.line
		}
	}
	if len(found) == 0 {
		return nil, 0, 0
	}
	ordered := make([]string, 0, len(found))
	for _, pattern := range codeSourcePatterns {
		if found[pattern.key] {
			ordered = append(ordered, pattern.key)
		}
	}
	boost := 0.30
	if kind == codeScopeProximity && nearestDist > codeSourceNearLines {
		boost = 0.20
	}
	return ordered, nearestLine, boost
}

func buildBraceScopes(lines []string) codeScopes {
	scopes := codeScopes{
		initial: make([]string, len(lines)),
		events:  make([][]codeScopeEvent, len(lines)),
	}
	var stack []int
	nextID := 1
	key := func() string {
		if len(stack) == 0 {
			return "root"
		}
		parts := make([]string, len(stack))
		for i, id := range stack {
			parts[i] = strconv.Itoa(id)
		}
		return strings.Join(parts, ".")
	}
	inBlockComment := false
	for i, line := range lines {
		scopes.initial[i] = key()
		var events []codeScopeEvent
		var quote byte
		escaped := false
		for j := 0; j < len(line); j++ {
			c := line[j]
			if inBlockComment {
				if c == '*' && j+1 < len(line) && line[j+1] == '/' {
					inBlockComment = false
					j++
				}
				continue
			}
			if quote != 0 {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '/' && j+1 < len(line) {
				if line[j+1] == '/' {
					break
				}
				if line[j+1] == '*' {
					inBlockComment = true
					j++
					continue
				}
			}
			if c == '"' || c == '\'' || c == '`' {
				quote = c
				continue
			}
			switch c {
			case '{':
				stack = append(stack, nextID)
				nextID++
				events = append(events, codeScopeEvent{col: j + 1, scope: key()})
			case '}':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				events = append(events, codeScopeEvent{col: j + 1, scope: key()})
			}
		}
		scopes.events[i] = events
	}
	return scopes
}

func buildPythonScopes(lines []string) codeScopes {
	scopes := codeScopes{
		initial: make([]string, len(lines)),
		events:  make([][]codeScopeEvent, len(lines)),
	}
	type pyBlock struct {
		indent  int
		scopeID int
	}
	stack := []pyBlock{{indent: -1, scopeID: 0}}
	nextID := 1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			scopes.initial[i] = strconv.Itoa(stack[len(stack)-1].scopeID)
			continue
		}
		indent := codeIndentWidth(line)
		for len(stack) > 1 && indent <= stack[len(stack)-1].indent {
			stack = stack[:len(stack)-1]
		}
		scopes.initial[i] = strconv.Itoa(stack[len(stack)-1].scopeID)
		if strings.HasSuffix(trimmed, ":") {
			scopeID := stack[len(stack)-1].scopeID
			if isPythonDefOrClass(trimmed) {
				scopeID = nextID
				nextID++
			}
			stack = append(stack, pyBlock{indent: indent, scopeID: scopeID})
		}
	}
	return scopes
}

func codeIndentWidth(line string) int {
	width := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			width++
		case '\t':
			width += 4
		default:
			return width
		}
	}
	return width
}

func isPythonDefOrClass(trimmed string) bool {
	return strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") || strings.HasPrefix(trimmed, "class ")
}

// codeScopesOverlap reports whether two block-path scope keys share the same
// enclosing block, meaning one path is the other or extends it. Sibling
// functions and sibling methods share only the root and do not overlap.
func codeScopesOverlap(a, b string) bool {
	return codeScopeContains(a, b) || codeScopeContains(b, a)
}

func codeScopeContains(ancestor, descendant string) bool {
	if ancestor == descendant {
		return true
	}
	return ancestor != "" && strings.HasPrefix(descendant, ancestor+".")
}

func absInt(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

func codePathHas(path string, hints map[string]bool) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if hints[strings.ToLower(part)] {
			return true
		}
	}
	return false
}

func codeScore(weight float64, sinkCount int, sourceBoost float64, hot, noisy bool) float64 {
	value := weight + sourceBoost
	if sinkCount > 1 {
		value += minFloat(0.15*float64(sinkCount-1), 0.40)
	}
	if hot {
		value += 0.10
	}
	if noisy {
		value -= 0.20
	}
	if value < 0 {
		value = 0
	}
	if value > 1 {
		value = 1
	}
	return mathRound(value*1000) / 1000
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func mathRound(value float64) float64 {
	if value < 0 {
		return -mathRound(-value)
	}
	return float64(int64(value + 0.5))
}

func formatScore(value float64) string {
	return strconv.FormatFloat(value, 'f', 3, 64)
}

func codeSeverity(score float64) string {
	switch {
	case score >= 0.90:
		return "high"
	case score >= 0.70:
		return "medium"
	default:
		return "low"
	}
}

func codeSinkByKey(key string) codeSinkPattern {
	for _, pattern := range codeSinkPatterns {
		if pattern.key == key {
			return pattern
		}
	}
	return codeSinkPattern{phase: "impact", technique: "T1190", remediation: "Review the source-to-sink path and validate it in an isolated lab."}
}

func itoa(value int) string {
	return strconv.Itoa(value)
}
