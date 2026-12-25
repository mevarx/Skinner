package redteam

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanSourceTree(t *testing.T) {
	root := t.TempDir()
	vulnerable := `import os
from flask import request

def run():
    user_value = request.args.get("cmd")
    os.system(user_value)
`
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(vulnerable), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "util.ts"), []byte("export const add = (a: number, b: number) => a + b;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "node_modules", "dep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "node_modules", "dep", "index.js"), []byte("eval(req.body.x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "binary.py"), []byte{0x00, 0x01, 0x02}, 0o600); err != nil {
		t.Fatal(err)
	}

	rep := ScanSourceTree(root, CodeScanOptions{})
	if rep.Verdict != "actionable" || rep.Reviewed != 3 {
		t.Fatalf("expected actionable scan over three candidate files, got %+v", rep)
	}
	if len(rep.Hits) == 0 || rep.Hits[0].Path != "app.py" || rep.Hits[0].Sink != "os_exec" {
		t.Fatalf("expected os_exec at app.py first, got %+v", rep.Hits)
	}
	if len(rep.Hits[0].Sources) == 0 || !containsString(rep.Hits[0].Sources, "http_param") {
		t.Fatalf("expected http_param source on app.py, got %+v", rep.Hits[0])
	}
	for _, hit := range rep.Hits {
		if strings.Contains(hit.Path, "node_modules") {
			t.Fatalf("noise directory must be skipped: %+v", hit)
		}
	}
	raw, _ := json.Marshal(rep)
	for _, leak := range []string{"user_value", "os.system(user_value)", "request.args"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("codescan report leaked source %q: %s", leak, raw)
		}
	}

	limited := ScanSourceTree(root, CodeScanOptions{Extensions: ".ts", MaxFiles: 1})
	if limited.Verdict != "clear" || len(limited.Hits) != 0 || limited.Reviewed != 1 {
		t.Fatalf("expected extension-limited clean scan, got %+v", limited)
	}

	if rep := ScanSourceTree(filepath.Join(root, "missing"), CodeScanOptions{}); rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
		t.Fatalf("expected incomplete for a missing root, got %+v", rep)
	}
	if rep := ScanSourceTree("", CodeScanOptions{}); rep.Verdict != "incomplete" {
		t.Fatalf("expected incomplete for an empty root, got %+v", rep)
	}
}

func TestScanSourceTreeResistsSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.py"), []byte("os.system(request.args.get('x'))\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	rep := ScanSourceTree(root, CodeScanOptions{})
	if rep.Verdict != "clear" || rep.Reviewed != 0 {
		t.Fatalf("symlinked directory must not be walked, got %+v", rep)
	}
}

func TestScanSourceTreeGoAST(t *testing.T) {
	t.Run("ignores comments and string literals", func(t *testing.T) {
		root := t.TempDir()
		cleanGo := `package sample

// exec.Command("sh", "-c", "id")
// os.Open("/etc/passwd")
// db.QueryContext(ctx, "SELECT * FROM users")
/*
http.Get("https://example.invalid")
template.HTML(userInput)
InsecureSkipVerify: true
api_key = "SUPERSECRETVALUE123456"
*/
func Describe() string {
	_ = "exec.CommandContext(ctx, cmd)"
	_ = "os.ReadFile(p) os.WriteFile(p, b, 0o600) http.Post(u, t, r)"
	_ = "template.HTML(s) db.Query(q) db.Exec(q) db.ExecContext(ctx, q)"
	return "ok"
}
`
		if err := os.WriteFile(filepath.Join(root, "clean.go"), []byte(cleanGo), 0o600); err != nil {
			t.Fatal(err)
		}
		rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".go"})
		if rep.Verdict != "clear" || len(rep.Hits) != 0 || rep.Reviewed != 1 {
			t.Fatalf("expected clear scan for comments/strings only, got %+v", rep)
		}
	})

	t.Run("detects real call expression sinks without leaking source", func(t *testing.T) {
		root := t.TempDir()
		vulnGo := `package sample

import (
	"context"
	"crypto/tls"
	"database/sql"
	"html/template"
	"net/http"
	"os"
	myexec "os/exec"
)

func Handle(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	cmdArg := r.URL.Query().Get("cmd")
	apiKey := "SECRETTOKENVALUE123456"
	_ = apiKey
	_ = myexec.Command("sh", "-c", cmdArg)
	_ = myexec.CommandContext(context.Background(), cmdArg)
	_, _ = os.Open(cmdArg)
	_, _ = os.ReadFile(cmdArg)
	_ = os.WriteFile(cmdArg, nil, 0o600)
	_, _ = http.Get(cmdArg)
	_, _ = http.Post(cmdArg, "text/plain", nil)
	_ = template.HTML(cmdArg)
	_, _ = db.Query(cmdArg)
	_, _ = db.Exec(cmdArg)
	_, _ = db.QueryContext(r.Context(), cmdArg)
	_, _ = db.ExecContext(r.Context(), cmdArg)
	_ = &tls.Config{InsecureSkipVerify: true}
}
`
		if err := os.WriteFile(filepath.Join(root, "handler.go"), []byte(vulnGo), 0o600); err != nil {
			t.Fatal(err)
		}
		rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".go"})
		if rep.Verdict != "actionable" {
			t.Fatalf("expected actionable scan, got %+v", rep)
		}
		want := map[string]bool{
			"os_exec":         false,
			"path":            false,
			"ssrf":            false,
			"xss":             false,
			"sql":             false,
			"auth":            false,
			"secret_hardcode": false,
		}
		for _, hit := range rep.Hits {
			if _, ok := want[hit.Sink]; ok {
				want[hit.Sink] = true
			}
			if !containsString(hit.Sources, "http_param") {
				t.Fatalf("expected http_param source on %+v", hit)
			}
		}
		for sink, seen := range want {
			if !seen {
				t.Errorf("expected sink %q to be detected; hits=%+v", sink, rep.Hits)
			}
		}
		// Ensure r.URL.Query() on line 14 is not misclassified as a SQL sink.
		for _, hit := range rep.Hits {
			if hit.Sink == "sql" && hit.Line == 14 {
				t.Fatalf("r.URL.Query() must not be classified as sql sink: %+v", hit)
			}
		}
		raw, _ := json.Marshal(rep)
		for _, leak := range []string{"SECRETTOKENVALUE123456", "myexec.Command", "cmdArg", "r.URL.Query"} {
			if bytes.Contains(raw, []byte(leak)) {
				t.Fatalf("codescan report leaked source %q: %s", leak, raw)
			}
		}
	})

	t.Run("falls back to regex when go file fails to parse", func(t *testing.T) {
		root := t.TempDir()
		brokenGo := "package broken\nfunc ( {\n\tos.system(request.args.get(\"x\"))\n"
		if err := os.WriteFile(filepath.Join(root, "broken.go"), []byte(brokenGo), 0o600); err != nil {
			t.Fatal(err)
		}
		rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".go"})
		if rep.Verdict != "actionable" || len(rep.Hits) == 0 || rep.Hits[0].Sink != "os_exec" {
			t.Fatalf("expected regex fallback to catch os_exec on broken Go file, got %+v", rep)
		}
	})

	t.Run("ignores InsecureSkipVerify false", func(t *testing.T) {
		root := t.TempDir()
		safeTLS := "package safe\nimport \"crypto/tls\"\nfunc f() *tls.Config { return &tls.Config{InsecureSkipVerify: false} }\n"
		if err := os.WriteFile(filepath.Join(root, "tls.go"), []byte(safeTLS), 0o600); err != nil {
			t.Fatal(err)
		}
		rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".go"})
		if rep.Verdict != "clear" || len(rep.Hits) != 0 {
			t.Fatalf("expected clear scan for InsecureSkipVerify: false, got %+v", rep)
		}
	})
}

func TestScanSourceTreeScopesSourcesToFunctions(t *testing.T) {
	root := t.TempDir()
	goSource := `package sample

import (
	"net/http"
	"os"
)

// Read pulls a request parameter but has no sink.
func Read(r *http.Request) string {
	return r.URL.Query().Get("q")
}

// Isolated has a sink but no source of its own.
func Isolated() {
	_ = os.Remove("/tmp/x")
}

func Handle(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	_ = os.Remove(cmd)
}
`
	if err := os.WriteFile(filepath.Join(root, "handler.go"), []byte(goSource), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".go"})
	var isolated, handle *CodeHit
	for i := range rep.Hits {
		switch rep.Hits[i].Line {
		case 15:
			isolated = &rep.Hits[i]
		case 20:
			handle = &rep.Hits[i]
		}
	}
	if isolated == nil || isolated.Sink != "path" {
		t.Fatalf("expected isolated path sink on line 15, got %+v", rep.Hits)
	}
	if len(isolated.Sources) != 0 || isolated.SourceLine != 0 {
		t.Fatalf("sink in Isolated must not inherit Read's source: %+v", isolated)
	}
	if handle == nil || handle.Sink != "path" {
		t.Fatalf("expected Handle path sink on line 20, got %+v", rep.Hits)
	}
	if !containsString(handle.Sources, "http_param") || handle.SourceLine != 19 {
		t.Fatalf("Handle sink must carry its local http_param source from line 19: %+v", handle)
	}
	if handle.Score <= isolated.Score {
		t.Fatalf("source-reachable hit should outrank isolated hit: handle=%v isolated=%v", handle.Score, isolated.Score)
	}
}

func TestScanSourceTreePythonFunctionScopes(t *testing.T) {
	root := t.TempDir()
	pySource := `from flask import request
import os

def read_only():
    return request.args.get("name")

def run_command():
    os.system("echo hi")

def combined():
    value = request.args.get("cmd")
    os.system(value)
`
	if err := os.WriteFile(filepath.Join(root, "views.py"), []byte(pySource), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".py"})
	var isolated, combined *CodeHit
	for i := range rep.Hits {
		switch rep.Hits[i].Line {
		case 8:
			isolated = &rep.Hits[i]
		case 12:
			combined = &rep.Hits[i]
		}
	}
	if isolated == nil || isolated.Sink != "os_exec" {
		t.Fatalf("expected os_exec sink on line 8, got %+v", rep.Hits)
	}
	if len(isolated.Sources) != 0 || isolated.SourceLine != 0 {
		t.Fatalf("sink in run_command must not inherit read_only's source: %+v", isolated)
	}
	if combined == nil || !containsString(combined.Sources, "http_param") || combined.SourceLine != 11 {
		t.Fatalf("combined sink must carry its local http_param source from line 11: %+v", combined)
	}
}

func TestScanSourceTreeGoFuncLitScopes(t *testing.T) {
	root := t.TempDir()
	goSource := `package main

import (
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = r.URL.Query().Get("x")
	})
	http.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		_ = exec.Command("echo", "ok")
	})
	http.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		cmd := r.URL.Query().Get("cmd")
		_ = exec.Command(cmd)
	})
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(goSource), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".go"})
	var isolated, combined *CodeHit
	for i := range rep.Hits {
		switch rep.Hits[i].Line {
		case 13:
			isolated = &rep.Hits[i]
		case 17:
			combined = &rep.Hits[i]
		}
	}
	if isolated == nil || isolated.Sink != "os_exec" {
		t.Fatalf("expected os_exec sink on line 13, got %+v", rep.Hits)
	}
	if len(isolated.Sources) != 0 || isolated.SourceLine != 0 {
		t.Fatalf("sibling FuncLit sink must not inherit another closure's source: %+v", isolated)
	}
	if combined == nil || !containsString(combined.Sources, "http_param") || combined.SourceLine != 16 {
		t.Fatalf("FuncLit sink must keep its own http_param source from line 16: %+v", combined)
	}
}

func TestScanSourceTreeBraceBlockScopes(t *testing.T) {
	root := t.TempDir()
	jsSource := `function readInput(req) {
  return req.query.name;
}
function runCommand() {
  eval(payload);
}
function combined(req) {
  const value = req.query.cmd;
  eval(value);
}
`
	if err := os.WriteFile(filepath.Join(root, "routes.js"), []byte(jsSource), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".js"})
	var isolated, combined *CodeHit
	for i := range rep.Hits {
		switch rep.Hits[i].Line {
		case 5:
			isolated = &rep.Hits[i]
		case 9:
			combined = &rep.Hits[i]
		}
	}
	if isolated == nil || isolated.Sink != "code_exec" {
		t.Fatalf("expected code_exec sink on line 5, got %+v", rep.Hits)
	}
	if len(isolated.Sources) != 0 || isolated.SourceLine != 0 {
		t.Fatalf("eval in runCommand must not inherit readInput's source: %+v", isolated)
	}
	if combined == nil || !containsString(combined.Sources, "http_param") || combined.SourceLine != 8 {
		t.Fatalf("combined eval must carry its local http_param source from line 8: %+v", combined)
	}
	if combined.Score <= isolated.Score {
		t.Fatalf("scoped source hit should outrank isolated hit: combined=%v isolated=%v", combined.Score, isolated.Score)
	}
}

func TestScanSourceTreeProximityFallback(t *testing.T) {
	root := t.TempDir()
	lines := []string{"open(path) { |f| f.read }", "eval(user_input)"}
	for i := 0; i < 45; i++ {
		lines = append(lines, "# filler")
	}
	lines = append(lines, "eval(far_input)")
	if err := os.WriteFile(filepath.Join(root, "worker.rb"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := ScanSourceTree(root, CodeScanOptions{Extensions: ".rb"})
	var near, far *CodeHit
	for i := range rep.Hits {
		switch rep.Hits[i].Line {
		case 2:
			near = &rep.Hits[i]
		case 48:
			far = &rep.Hits[i]
		}
	}
	if near == nil || far == nil {
		t.Fatalf("expected near and far eval hits, got %+v", rep.Hits)
	}
	if !containsString(near.Sources, "file_read") || near.SourceLine != 1 {
		t.Fatalf("near sink must carry the file_read source from line 1: %+v", near)
	}
	if len(far.Sources) != 0 || far.SourceLine != 0 {
		t.Fatalf("source outside the proximity window must not taint far sink: %+v", far)
	}
	if near.Score <= far.Score {
		t.Fatalf("near sink should outrank far sink: near=%v far=%v", near.Score, far.Score)
	}
}
