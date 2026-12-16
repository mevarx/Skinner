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
