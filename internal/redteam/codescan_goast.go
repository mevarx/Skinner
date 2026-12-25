package redteam

import (
	"go/ast"
	"go/parser"
	"go/token"
	stdpath "path"
	"regexp"
	"strconv"
	"strings"
)

var (
	goSecretNameRE  = regexp.MustCompile(`(?i)(api_?key|secret_?key|password|token|private_?key)`)
	goSecretValueRE = regexp.MustCompile(`^[A-Za-z0-9+/_\-]{16,}$`)
)

var goDefaultPkgPaths = map[string]string{
	"des":      "crypto/des",
	"exec":     "os/exec",
	"gob":      "encoding/gob",
	"http":     "net/http",
	"io":       "io",
	"ioutil":   "io/ioutil",
	"md5":      "crypto/md5",
	"os":       "os",
	"plugin":   "plugin",
	"rand":     "math/rand",
	"rc4":      "crypto/rc4",
	"sha1":     "crypto/sha1",
	"syscall":  "syscall",
	"template": "html/template",
	"xml":      "encoding/xml",
	"yaml":     "gopkg.in/yaml.v3",
}

var goSourceOrder = []string{
	"http_param",
	"env",
	"cli",
	"stdin",
	"file_read",
	"network",
}

var goSQLMethods = map[string]bool{
	"Query":           true,
	"QueryContext":    true,
	"QueryRow":        true,
	"QueryRowContext": true,
	"Exec":            true,
	"ExecContext":     true,
	"Raw":             true,
}

type goRawHit struct {
	sink string
	line int
}

// scanGoAST parses Go source with go/parser and inspects AST nodes for real
// call-expression sinks, TLS verification bypasses, and hardcoded secret
// assignments while ignoring comments and string-literal-only false positives.
// Source markers are attributed to the enclosing declared function, so a sink
// in one function is not marked source-reachable because another function
// reads a request parameter. It returns ok=false when parsing fails so the
// caller can fall back to the regex scanner. No source snippet, matched value,
// or secret is ever recorded.
func scanGoAST(rel string, src []byte, hot, noisy bool) ([]CodeHit, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return nil, false
	}

	imports, dotImports := collectGoImports(file)
	resolvePkg := func(name string) string {
		if pkgPath, ok := imports[name]; ok {
			return pkgPath
		}
		if pkgPath, ok := goDefaultPkgPaths[name]; ok {
			return pkgPath
		}
		return ""
	}

	type scopedHit struct {
		sink  string
		line  int
		scope int
	}
	type scopedSource struct {
		key   string
		line  int
		scope int
	}
	var rawHits []scopedHit
	var rawSources []scopedSource
	sinkCounts := make(map[string]int)
	addHit := func(sink string, pos token.Pos, scope int) {
		line := fset.Position(pos).Line
		if line <= 0 {
			return
		}
		rawHits = append(rawHits, scopedHit{sink: sink, line: line, scope: scope})
		sinkCounts[sink]++
	}
	addSource := func(source string, pos token.Pos, scope int) {
		line := fset.Position(pos).Line
		if line <= 0 {
			return
		}
		rawSources = append(rawSources, scopedSource{key: source, line: line, scope: scope})
	}
	var inspect func(root ast.Node, scope int)
	nextScope := 0
	inspect = func(root ast.Node, scope int) {
		ast.Inspect(root, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok && lit != root {
				nextScope++
				inspect(lit, nextScope)
				return false
			}
			switch node := n.(type) {
			case *ast.CallExpr:
				if sink := classifyGoCall(node.Fun, imports, dotImports, resolvePkg); sink != "" {
					addHit(sink, node.Pos(), scope)
				}
				if source := classifyGoCallSource(node.Fun, resolvePkg); source != "" {
					addSource(source, node.Pos(), scope)
				}
			case *ast.SelectorExpr:
				if source := classifyGoSelectorSource(node, resolvePkg); source != "" {
					addSource(source, node.Pos(), scope)
				}
			case *ast.KeyValueExpr:
				if key, ok := node.Key.(*ast.Ident); ok {
					if key.Name == "InsecureSkipVerify" && isBoolTrueIdent(node.Value) {
						addHit("auth", node.Pos(), scope)
					} else if isHardcodedSecretAssign(key.Name, node.Value) {
						addHit("secret_hardcode", node.Pos(), scope)
					}
				}
			case *ast.AssignStmt:
				for i := 0; i < len(node.Lhs) && i < len(node.Rhs); i++ {
					lhsName := goAssignedName(node.Lhs[i])
					if lhsName == "InsecureSkipVerify" && isBoolTrueIdent(node.Rhs[i]) {
						addHit("auth", node.Lhs[i].Pos(), scope)
					} else if isHardcodedSecretAssign(lhsName, node.Rhs[i]) {
						addHit("secret_hardcode", node.Lhs[i].Pos(), scope)
					}
				}
			case *ast.ValueSpec:
				for i := 0; i < len(node.Names) && i < len(node.Values); i++ {
					if isHardcodedSecretAssign(node.Names[i].Name, node.Values[i]) {
						addHit("secret_hardcode", node.Names[i].Pos(), scope)
					}
				}
			}
			return true
		})
	}

	// Each declared function and function literal is its own source-attribution
	// scope. Package-level declarations share scope 0; a source in one function
	// or closure never taints a sink in another.
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			nextScope++
			inspect(fn, nextScope)
			continue
		}
		inspect(decl, 0)
	}

	seen := make(map[string]bool, len(rawHits))
	var hits []CodeHit
	for _, raw := range rawHits {
		dedupKey := raw.sink + ":" + itoa(raw.line)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true
		pattern := codeSinkByKey(raw.sink)
		found := make(map[string]bool)
		nearestLine := 0
		nearestDist := -1
		for _, source := range rawSources {
			if source.scope != raw.scope {
				continue
			}
			found[source.key] = true
			dist := absInt(source.line - raw.line)
			if nearestDist < 0 || dist < nearestDist || (dist == nearestDist && source.line < nearestLine) {
				nearestDist = dist
				nearestLine = source.line
			}
		}
		var sources []string
		for _, key := range goSourceOrder {
			if found[key] {
				sources = append(sources, key)
			}
		}
		var sourceBoost float64
		if len(sources) > 0 {
			sourceBoost = 0.30
		}
		hits = append(hits, CodeHit{
			Path:       rel,
			Line:       raw.line,
			Sink:       raw.sink,
			Sources:    sources,
			SourceLine: nearestLine,
			Score:      codeScore(pattern.weight, sinkCounts[raw.sink], sourceBoost, hot, noisy),
		})
	}
	return hits, true
}

func collectGoImports(file *ast.File) (map[string]string, map[string]bool) {
	imports := make(map[string]string, len(file.Imports))
	dotImports := make(map[string]bool)
	for _, spec := range file.Imports {
		pkgPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if spec.Name != nil {
			switch spec.Name.Name {
			case "_":
				continue
			case ".":
				dotImports[pkgPath] = true
			default:
				imports[spec.Name.Name] = pkgPath
			}
			continue
		}
		base := stdpath.Base(pkgPath)
		if strings.HasPrefix(base, "v") && len(base) > 1 {
			if _, err := strconv.Atoi(base[1:]); err == nil {
				base = stdpath.Base(stdpath.Dir(pkgPath))
			}
		}
		if idx := strings.Index(base, ".v"); idx > 0 {
			if _, err := strconv.Atoi(base[idx+2:]); err == nil {
				base = base[:idx]
			}
		}
		imports[base] = pkgPath
	}
	return imports, dotImports
}

func classifyGoCall(fun ast.Expr, imports map[string]string, dotImports map[string]bool, resolvePkg func(string) string) string {
	switch fn := fun.(type) {
	case *ast.SelectorExpr:
		if pkgIdent, ok := fn.X.(*ast.Ident); ok {
			if pkgPath := resolvePkg(pkgIdent.Name); pkgPath != "" {
				return classifyGoPkgCall(pkgPath, fn.Sel.Name)
			}
			if _, isImported := imports[pkgIdent.Name]; !isImported && goSQLMethods[fn.Sel.Name] {
				return "sql"
			}
			return ""
		}
		if sel, ok := fn.X.(*ast.SelectorExpr); ok {
			if pkgIdent, ok := sel.X.(*ast.Ident); ok {
				if resolvePkg(pkgIdent.Name) == "net/http" && sel.Sel.Name == "DefaultClient" {
					switch fn.Sel.Name {
					case "Get", "Post", "PostForm", "Head", "Do":
						return "ssrf"
					}
				}
			}
		}
		if fn.Sel.Name == "Parse" && isTemplateNewCall(fn.X, resolvePkg) {
			return "ssti"
		}
		if goSQLMethods[fn.Sel.Name] {
			if fn.Sel.Name == "Query" {
				if parent, ok := fn.X.(*ast.SelectorExpr); ok && parent.Sel.Name == "URL" {
					return ""
				}
			}
			return "sql"
		}
	case *ast.Ident:
		for pkgPath := range dotImports {
			if sink := classifyGoPkgCall(pkgPath, fn.Name); sink != "" {
				return sink
			}
		}
	}
	return ""
}

func isTemplateNewCall(expr ast.Expr, resolvePkg func(string) string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "New" {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	pkgPath := resolvePkg(pkgIdent.Name)
	return pkgPath == "text/template" || pkgPath == "html/template"
}

func classifyGoPkgCall(pkgPath, name string) string {
	switch pkgPath {
	case "os/exec":
		if name == "Command" || name == "CommandContext" {
			return "os_exec"
		}
	case "syscall":
		if name == "Exec" || name == "ForkExec" || name == "StartProcess" {
			return "os_exec"
		}
	case "plugin":
		if name == "Open" {
			return "code_exec"
		}
	case "os":
		switch name {
		case "StartProcess":
			return "os_exec"
		case "Open", "OpenFile", "ReadFile", "WriteFile", "Create", "Remove", "RemoveAll":
			return "path"
		}
	case "io/ioutil":
		if name == "ReadFile" || name == "WriteFile" {
			return "path"
		}
	case "net/http":
		switch name {
		case "Get", "Post", "PostForm", "Head", "NewRequest", "NewRequestWithContext":
			return "ssrf"
		case "ServeFile":
			return "path"
		}
	case "html/template":
		switch name {
		case "HTML", "HTMLAttr", "JS", "JSStr", "URL", "CSS", "Srcset":
			return "xss"
		case "New", "ParseFiles", "ParseGlob":
			return "ssti"
		}
	case "text/template":
		switch name {
		case "New", "ParseFiles", "ParseGlob":
			return "ssti"
		}
	case "encoding/gob":
		if name == "NewDecoder" {
			return "deserialize"
		}
	case "gopkg.in/yaml.v2", "gopkg.in/yaml.v3", "sigs.k8s.io/yaml":
		if name == "Unmarshal" {
			return "deserialize"
		}
	case "encoding/xml":
		if name == "Unmarshal" || name == "NewDecoder" {
			return "xxe"
		}
	case "crypto/md5", "crypto/sha1":
		if name == "New" || name == "Sum" {
			return "crypto"
		}
	case "crypto/des":
		if name == "NewCipher" || name == "NewTripleDESCipher" {
			return "crypto"
		}
	case "crypto/rc4":
		if name == "NewCipher" {
			return "crypto"
		}
	case "math/rand":
		switch name {
		case "Int", "Intn", "Int31", "Int31n", "Int63", "Int63n", "Float32", "Float64", "Read", "Seed":
			return "crypto"
		}
	}
	return ""
}

func classifyGoCallSource(fun ast.Expr, resolvePkg func(string) string) string {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if pkgIdent, ok := sel.X.(*ast.Ident); ok {
		pkgPath := resolvePkg(pkgIdent.Name)
		switch pkgPath {
		case "os":
			switch sel.Sel.Name {
			case "Getenv", "LookupEnv", "Environ":
				return "env"
			case "Open", "OpenFile", "ReadFile":
				return "file_read"
			}
		case "io/ioutil":
			if sel.Sel.Name == "ReadFile" {
				return "file_read"
			}
		case "io":
			if sel.Sel.Name == "ReadAll" {
				return "file_read"
			}
		}
	}
	switch sel.Sel.Name {
	case "FormValue", "PostFormValue", "PathValue", "Cookie", "Cookies":
		return "http_param"
	case "Query":
		if parent, ok := sel.X.(*ast.SelectorExpr); ok && parent.Sel.Name == "URL" {
			return "http_param"
		}
	case "Get":
		if parent, ok := sel.X.(*ast.SelectorExpr); ok && parent.Sel.Name == "Header" {
			return "http_param"
		}
	}
	return ""
}

func classifyGoSelectorSource(sel *ast.SelectorExpr, resolvePkg func(string) string) string {
	if pkgIdent, ok := sel.X.(*ast.Ident); ok && resolvePkg(pkgIdent.Name) == "os" {
		switch sel.Sel.Name {
		case "Args":
			return "cli"
		case "Stdin":
			return "stdin"
		}
	}
	switch sel.Sel.Name {
	case "MultipartForm", "PostForm":
		return "http_param"
	}
	return ""
}

func goAssignedName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	default:
		return ""
	}
}

func isBoolTrueIdent(expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == "true"
}

func isHardcodedSecretAssign(name string, value ast.Expr) bool {
	if name == "" || !goSecretNameRE.MatchString(name) {
		return false
	}
	lit, ok := value.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	unquoted, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	return goSecretValueRE.MatchString(unquoted)
}
