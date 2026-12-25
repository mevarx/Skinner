package redteam

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyArtifacts(t *testing.T) {
	root := t.TempDir()
	content := []byte("finding body\n")
	if err := os.MkdirAll(filepath.Join(root, "reports"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "reports", "finding.md"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	manifest := fmt.Sprintf(`{
	  "engagement":"lab-a",
	  "artifacts":[
	    {"id":"find-1","path":"reports/finding.md","sha256":%q,"size":%d,"kind":"finding","status":"committed","severity":"high","actor":"scribe"}
	  ]
	}`, hex.EncodeToString(digest[:]), len(content))
	rep := VerifyArtifacts(strings.NewReader(manifest), root)
	if rep.Verdict != "clear" || len(rep.Findings) != 0 || !rep.Verified || rep.VerifiedCount != 1 {
		t.Fatalf("expected a clean verified manifest, got %+v", rep)
	}
	if len(rep.Rows) != 1 || !rep.Rows[0].HashOK || !rep.Rows[0].SizeOK {
		t.Fatalf("unexpected rows: %+v", rep.Rows)
	}

	if err := os.WriteFile(filepath.Join(root, "reports", "finding.md"), []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = VerifyArtifacts(strings.NewReader(manifest), root)
	if rep.Verdict != "actionable" || !hasArtifactRule(rep, "artifacts-hash-mismatch") {
		t.Fatalf("expected a hash mismatch, got %+v", rep)
	}
	if rep.VerifiedCount != 0 {
		t.Fatalf("a hash mismatch must not count as verified: %+v", rep)
	}
	if err := os.Remove(filepath.Join(root, "reports", "finding.md")); err != nil {
		t.Fatal(err)
	}
	rep = VerifyArtifacts(strings.NewReader(manifest), root)
	if !hasArtifactRule(rep, "artifacts-missing") {
		t.Fatalf("expected a missing artifact, got %+v", rep)
	}

	schemaOnly := VerifyArtifacts(strings.NewReader(manifest), "")
	if schemaOnly.Verdict != "clear" || schemaOnly.Verified {
		t.Fatalf("schema-only verification must not claim file verification: %+v", schemaOnly)
	}
}

func TestVerifyArtifactsRejectsBrokenManifests(t *testing.T) {
	root := t.TempDir()
	broken := `{
	  "engagement":"",
	  "artifacts":[
	    {"id":"dup","path":"../escape.md","sha256":"nope","size":-1,"kind":"weird","status":"nope","actor":""},
	    {"id":"dup","path":"a.md","sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":1,"kind":"finding","status":"committed"},
	    {"id":"","path":"b.md"},
	    {"id":"ref","path":"c.md","sha256":"0000000000000000000000000000000000000000000000000000000000000000","kind":"report","status":"draft","evidence_refs":["../../secret"]},
	    {"id":"unsevere","path":"d.md","sha256":"0000000000000000000000000000000000000000000000000000000000000000","kind":"finding","status":"committed"}
	  ],
	  "note":"password=SuperSecret123"
	}`
	rep := VerifyArtifacts(strings.NewReader(broken), root)
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable broken manifest, got %+v", rep)
	}
	for _, rule := range []string{
		"artifacts-engagement-missing", "artifacts-path-invalid", "artifacts-sha-invalid",
		"artifacts-kind-invalid", "artifacts-status-invalid", "artifacts-id-missing",
		"artifacts-duplicate-id", "artifacts-severity-missing", "artifacts-actor-missing",
		"artifacts-evidence-path", "artifacts-secret-value", "artifacts-size-invalid",
	} {
		if !hasArtifactRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	raw, _ := json.Marshal(rep)
	if bytes.Contains(raw, []byte("SuperSecret123")) {
		t.Fatal("artifact report leaked a secret value")
	}

	if rep := VerifyArtifacts(strings.NewReader(""), root); rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
		t.Fatalf("expected incomplete empty manifest, got %+v", rep)
	}
	if rep := VerifyArtifacts(strings.NewReader(`{"artifacts":[]}`), root); rep.Verdict != "incomplete" {
		t.Fatalf("expected incomplete empty artifacts, got %+v", rep)
	}
}

func TestVerifyArtifactsRefusesSymlinks(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "real.md")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "link.md")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	digest := sha256.Sum256([]byte("x"))
	manifest := fmt.Sprintf(`{"artifacts":[{"id":"a","path":"link.md","sha256":%q,"size":1,"kind":"evidence","status":"committed","actor":"recon"}]}`, hex.EncodeToString(digest[:]))
	rep := VerifyArtifacts(strings.NewReader(manifest), root)
	if !hasArtifactRule(rep, "artifacts-symlink") {
		t.Fatalf("expected a symlink refusal, got %+v", rep)
	}
}

func hasArtifactRule(rep ArtifactReport, rule string) bool {
	for _, finding := range rep.Findings {
		if finding.Rule == rule {
			return true
		}
	}
	return false
}

func TestVerifyArtifactsSizeHandling(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "empty.md"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "note.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyDigest := sha256.Sum256(nil)
	noteDigest := sha256.Sum256([]byte("x"))
	manifest := func(size string) string {
		if size != "" {
			size = ",\"size\":" + size
		}
		return fmt.Sprintf(`{"engagement":"lab-a","artifacts":[
			{"id":"zero-ok","path":"empty.md","sha256":%q%s,"kind":"evidence","status":"committed","actor":"recon"},
			{"id":"zero-mismatch","path":"note.md","sha256":%q%s,"kind":"evidence","status":"committed","actor":"recon"}
		]}`, hex.EncodeToString(emptyDigest[:]), size, hex.EncodeToString(noteDigest[:]), size)
	}

	// size 0 is an explicit empty-file check, not "unknown".
	rep := VerifyArtifacts(strings.NewReader(manifest("0")), root)
	if !hasArtifactRule(rep, "artifacts-size-mismatch") {
		t.Fatalf("expected size mismatch for non-empty file recorded as size 0, got %+v", rep)
	}
	if rep.VerifiedCount != 1 {
		t.Fatalf("only the empty file should verify with size 0, got %+v", rep)
	}
	if len(rep.Rows) != 2 {
		t.Fatalf("expected two rows, got %+v", rep.Rows)
	}
	for _, row := range rep.Rows {
		switch row.ID {
		case "zero-ok":
			if !row.SizeOK {
				t.Fatalf("zero-byte file with size 0 must verify: %+v", row)
			}
		case "zero-mismatch":
			if row.SizeOK {
				t.Fatalf("non-empty file with size 0 must not match: %+v", row)
			}
		default:
			t.Fatalf("unexpected row %+v", row)
		}
	}

	// Omitted size stays unknown and does not fail consistency.
	rep = VerifyArtifacts(strings.NewReader(manifest("")), root)
	if rep.Verdict != "clear" || len(rep.Findings) != 0 || rep.VerifiedCount != 2 {
		t.Fatalf("omitted size should verify by digest alone, got %+v", rep)
	}

	// Negative size is a manifest defect, not a size mismatch.
	rep = VerifyArtifacts(strings.NewReader(manifest("-5")), root)
	if !hasArtifactRule(rep, "artifacts-size-invalid") {
		t.Fatalf("expected negative size defect, got %+v", rep.Findings)
	}
	if hasArtifactRule(rep, "artifacts-size-mismatch") {
		t.Fatalf("negative size must not also be reported as a file mismatch: %+v", rep.Findings)
	}
	if rep.VerifiedCount != 0 {
		t.Fatalf("artifact with a negative size must not count as verified: %+v", rep)
	}
}
