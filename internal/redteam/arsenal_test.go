package redteam

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditArsenalClassifiesWithoutExecuting(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned.txt")
	files := map[string]string{
		"AD/Rubeus.exe":                   "write marker",
		"PostExploitation/mimikatz.exe":   "write marker",
		"Pivoting/chisel.exe":             "write marker",
		"ReverseShells/pentestmonkey.php": "write marker",
		"Enumeration/nmap.exe":            "write marker",
		"Phishing/gophish":                "write marker",
		"Tools/README.md":                 "collection notes",
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		// The body would drop a marker if any analyzer executed the file.
		body += "\n" + marker
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rep := AuditArsenal(dir)
	if rep.Check != "arsenal" || rep.Verdict != "actionable" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	want := []string{
		"arsenal-credential-dumping", "arsenal-kerberos-ad", "arsenal-c2-tunnel",
		"arsenal-reverse-shell", "arsenal-scanning", "arsenal-phishing",
	}
	got := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		got[f.Rule] = true
		if f.Remediation == "" || f.Technique == "" || f.Phase == "" || f.Severity == "" {
			t.Fatalf("incomplete finding: %+v", f)
		}
	}
	for _, rule := range want {
		if !got[rule] {
			t.Fatalf("missing %q in %+v", rule, rep.Findings)
		}
	}
	for _, ttp := range []string{"T1003", "T1558", "T1090", "T1059", "T1595", "T1566"} {
		if !containsString(rep.TTPs, ttp) {
			t.Fatalf("missing TTP %s in %v", ttp, rep.TTPs)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("arsenal analyzer executed a file; the marker exists")
	}
	if rep.Reviewed != len(files) {
		t.Fatalf("reviewed = %d, want %d", rep.Reviewed, len(files))
	}
}

func TestAuditArsenalEmptyAndMissing(t *testing.T) {
	for name, dir := range map[string]string{
		"empty":   t.TempDir(),
		"missing": filepath.Join(t.TempDir(), "gone"),
	} {
		rep := AuditArsenal(dir)
		if rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
			t.Fatalf("%s: expected an incomplete verdict, got %+v", name, rep)
		}
	}
}

func TestAuditArsenalCatalogFallback(t *testing.T) {
	dir := t.TempDir()
	// A catalog tool outside its usual folder still lands in the catch-all.
	if err := os.WriteFile(filepath.Join(dir, "CrackMapExec.txt"), []byte("staged"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := AuditArsenal(dir)
	if !strings.Contains(strings.Join(rulesOf(rep), ","), "arsenal-lateral-movement") &&
		!strings.Contains(strings.Join(rulesOf(rep), ","), "arsenal-known-tool") {
		t.Fatalf("catalog tool was not classified: %+v", rep.Findings)
	}
}

func rulesOf(rep Report) []string {
	out := make([]string, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		out = append(out, f.Rule)
	}
	return out
}
