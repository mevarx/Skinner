package redteam

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditKitTree(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":              "module example.test/kit\n",
		"core/proxy.go":       "package core\n\nimport \"net/http/httputil\"\n\nfunc p() { httputil.NewSingleHostReverseProxy(nil) }\n",
		"core/capture.go":     "package core\n\nfunc c(r *http.Request) { r.ParseForm(); r.AddCookie(nil) }\n",
		"templates/page.html": "<html>\n<script>hook()</script>\n</html>\n",
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rep := AuditKit(dir)
	if rep.Check != "kit" || rep.Verdict != "actionable" || rep.Reviewed != 4 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	want := []string{"kit-relay", "kit-form-capture", "kit-cookie-passthrough", "kit-script-injection", "kit-build-go"}
	got := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		got[f.Rule] = true
		if f.Remediation == "" || f.Technique == "" || f.Phase != "resource-development" {
			t.Fatalf("incomplete finding: %+v", f)
		}
	}
	for _, rule := range want {
		if !got[rule] {
			t.Fatalf("missing %q in %+v", rule, rep.Findings)
		}
	}
}

func TestAuditKitEmpty(t *testing.T) {
	rep := AuditKit(t.TempDir())
	if rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
		t.Fatalf("expected an incomplete verdict, got %+v", rep)
	}
}

func TestAuditKitSkipsOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("a"), MaxKitFileBytes+10)
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "small.go"), []byte("package small\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := AuditKit(dir)
	if rep.Reviewed != 1 {
		t.Fatalf("reviewed = %d, want 1 (oversized file skipped)", rep.Reviewed)
	}
}
