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

func TestAuditKitSkipsSymlinks(t *testing.T) {
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "outside.go")
	body := "package outside\n\nvar x = \"httputil.NewSingleHostReverseProxy\"\n"
	if err := os.WriteFile(secretFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "inside.go"), []byte("package inside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.go")
	if err := os.Symlink(secretFile, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	rep := AuditKit(dir)
	if rep.Reviewed != 1 {
		t.Fatalf("symlink should be skipped; reviewed = %d", rep.Reviewed)
	}
	if hasRule(rep, "kit-relay") {
		t.Fatalf("profiled file behind symlink outside the tree: %+v", rep.Findings)
	}
}

func TestAuditKitReportsCapsAsGaps(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.go", "b.go", "c.go"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("package kit\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep := auditKit(dir, 2, MaxKitTotalBytes)
	if rep.Reviewed != 2 || rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
		t.Fatalf("file cap should be reported as a gap: %+v", rep)
	}

	rep = auditKit(dir, MaxKitFiles, 8)
	if rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
		t.Fatalf("total byte cap should be reported as a gap: %+v", rep)
	}
}
