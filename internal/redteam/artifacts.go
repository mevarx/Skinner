package redteam

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxArtifactBytes = 64 << 20

// ArtifactReport is the deterministic result of checking an engagement
// artifact manifest. A matching hash proves consistency with the manifest, not
// authorship or authenticity.
type ArtifactReport struct {
	Check         string        `json:"check"`
	Verdict       string        `json:"verdict"`
	Engagement    string        `json:"engagement,omitempty"`
	Artifacts     int           `json:"artifacts"`
	Verified      bool          `json:"verified"`
	VerifiedCount int           `json:"verified_count"`
	Rows          []ArtifactRow `json:"rows"`
	Findings      []Finding     `json:"findings"`
	Gaps          []string      `json:"gaps,omitempty"`
	Notes         []string      `json:"notes,omitempty"`
}

// ArtifactRow is one manifest entry's integrity state. It carries no file body
// and no file content.
type ArtifactRow struct {
	ID       string `json:"id"`
	Path     string `json:"path"`
	Kind     string `json:"kind,omitempty"`
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity,omitempty"`
	Present  bool   `json:"present"`
	HashOK   bool   `json:"hash_ok"`
	SizeOK   bool   `json:"size_ok"`
}

type artifactManifest struct {
	Engagement string          `json:"engagement"`
	Artifacts  []artifactEntry `json:"artifacts"`
}

type artifactEntry struct {
	ID       string   `json:"id"`
	Path     string   `json:"path"`
	SHA256   string   `json:"sha256"`
	Size     *int64   `json:"size,omitempty"`
	Kind     string   `json:"kind,omitempty"`
	Status   string   `json:"status,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Actor    string   `json:"actor,omitempty"`
	Refs     []string `json:"evidence_refs,omitempty"`
}

var artifactKinds = map[string]bool{
	"finding": true, "report": true, "evidence": true, "plan": true, "note": true,
}

var artifactStatuses = map[string]bool{
	"draft": true, "committed": true, "superseded": true,
}

// VerifyArtifacts validates an artifact manifest offline. When root is
// non-empty it hashes the referenced workspace files and compares size and
// SHA-256. It never follows a symlink, executes a file, or contacts a service.
func VerifyArtifacts(in io.Reader, root string) ArtifactReport {
	report := ArtifactReport{
		Check: "artifacts", Rows: []ArtifactRow{}, Findings: []Finding{},
	}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		report.Verdict = "incomplete"
		return report
	}
	manifest, err := parseArtifactManifest(raw)
	if err != nil {
		report.Gaps = []string{"evidence is not a valid artifact manifest: " + err.Error()}
		report.Verdict = "incomplete"
		return report
	}
	report.Engagement = manifest.Engagement
	report.Artifacts = len(manifest.Artifacts)
	if len(manifest.Artifacts) == 0 {
		report.Gaps = []string{"artifact manifest contains no artifacts"}
		report.Verdict = "incomplete"
		return report
	}
	if len(manifest.Artifacts) > 1000 {
		report.Gaps = []string{"artifact manifest exceeds the 1000-artifact offline limit"}
		report.Verdict = "incomplete"
		return report
	}

	flag := func(rule, severity, indicator, remediation string) {
		report.Findings = append(report.Findings, Finding{
			Rule: rule, Severity: severity, Phase: "impact", Technique: "T1565",
			Indicator: indicator, Remediation: remediation,
		})
	}
	if strings.TrimSpace(manifest.Engagement) == "" {
		flag("artifacts-engagement-missing", "low", "engagement name is empty", "Record the engagement name so the manifest can be tied to its authorization record.")
	}

	rootAbs := ""
	if strings.TrimSpace(root) != "" {
		rootAbs, err = filepath.Abs(root)
		if err != nil {
			report.Gaps = append(report.Gaps, "artifact workspace path could not be resolved")
		} else if info, statErr := os.Stat(rootAbs); statErr != nil || !info.IsDir() {
			report.Gaps = append(report.Gaps, "artifact workspace is not a readable directory")
			rootAbs = ""
		} else {
			report.Verified = true
		}
	}

	seen := make(map[string]bool, len(manifest.Artifacts))
	for _, entry := range manifest.Artifacts {
		id := strings.TrimSpace(entry.ID)
		if id == "" {
			flag("artifacts-id-missing", "high", "an artifact has no id", "Give every artifact a stable id; revisions and links are keyed by it.")
			continue
		}
		if seen[id] {
			flag("artifacts-duplicate-id", "high", "duplicate artifact id "+id, "Keep one row per artifact id and supersede the old row explicitly.")
			continue
		}
		seen[id] = true
		row := ArtifactRow{
			ID: id, Path: entry.Path, Kind: strings.ToLower(strings.TrimSpace(entry.Kind)),
			Status:   strings.ToLower(strings.TrimSpace(entry.Status)),
			Severity: strings.ToLower(strings.TrimSpace(entry.Severity)),
		}
		if strings.TrimSpace(entry.Path) == "" {
			flag("artifacts-path-missing", "high", "artifact "+id+" has no path", "Record a workspace-relative path for every artifact.")
		} else if err := validateOpplanRef(entry.Path); err != nil {
			flag("artifacts-path-invalid", "high", "artifact "+id+" has an invalid path", err.Error())
		}
		if row.Kind == "" {
			row.Kind = "evidence"
		}
		if !artifactKinds[row.Kind] {
			flag("artifacts-kind-invalid", "medium", "artifact "+id+" has an unknown kind", "Use finding, report, evidence, plan, or note.")
		}
		if row.Status == "" {
			flag("artifacts-status-missing", "medium", "artifact "+id+" has no lifecycle status", "Record draft, committed, or superseded.")
		} else if !artifactStatuses[row.Status] {
			flag("artifacts-status-invalid", "medium", "artifact "+id+" has an unknown status", "Use draft, committed, or superseded.")
		}
		if row.Kind == "finding" && row.Severity == "" {
			flag("artifacts-severity-missing", "high", "finding artifact "+id+" has no severity", "Findings carry a calibrated severity so the report can be triaged.")
		}
		if row.Severity != "" && severityRank[row.Severity] == 0 {
			flag("artifacts-severity-invalid", "medium", "artifact "+id+" has an unknown severity", "Use low, medium, high, or critical.")
		}
		if row.Status == "committed" && strings.TrimSpace(entry.Actor) == "" {
			flag("artifacts-actor-missing", "low", "committed artifact "+id+" has no actor", "Record who committed the revision; an unattributed artifact cannot be reviewed.")
		}
		for _, ref := range entry.Refs {
			if err := validateOpplanRef(ref); err != nil {
				flag("artifacts-evidence-path", "medium", "artifact "+id+" has an invalid evidence reference", err.Error())
			}
		}
		expected, hashErr := normalizeSHA256(entry.SHA256)
		if hashErr != nil {
			flag("artifacts-sha-invalid", "high", "artifact "+id+" has no valid sha256", "Record the 64-hex SHA-256 of the stored artifact bytes.")
		}
		sizeInvalid := entry.Size != nil && *entry.Size < 0
		if sizeInvalid {
			flag("artifacts-size-invalid", "medium", "artifact "+id+" has a negative size", "Remove the size, or record the exact non-negative byte count of the stored artifact.")
		}
		if rootAbs != "" && expected != "" && strings.TrimSpace(entry.Path) != "" {
			result, verifyErr := verifyArtifactFile(rootAbs, entry.Path, expected, entry.Size)
			switch {
			case errors.Is(verifyErr, errArtifactSymlink):
				flag("artifacts-symlink", "high", "artifact "+id+" is a symlink", "Replace the link with the regular file that was actually reviewed; a symlink can change after the manifest is signed.")
			case errors.Is(verifyErr, errArtifactOversized):
				flag("artifacts-oversized", "medium", "artifact "+id+" exceeds the 64 MiB offline limit", "Keep large captures outside the manifest and record their external digest separately.")
			case errors.Is(verifyErr, os.ErrNotExist):
				flag("artifacts-missing", "high", "artifact "+id+" is missing at "+entry.Path, "Restore the artifact from the engagement archive, or remove the row and note why it is unavailable.")
			case verifyErr != nil:
				flag("artifacts-unreadable", "medium", "artifact "+id+" could not be read", verifyErr.Error())
			case !result.HashOK:
				flag("artifacts-hash-mismatch", "high", "artifact "+id+" does not match its recorded sha256", "Do not trust the changed artifact; re-review it and record a new digest if the change is legitimate.")
			case !result.SizeOK && !sizeInvalid:
				flag("artifacts-size-mismatch", "medium", "artifact "+id+" does not match its recorded size", "Recompute the manifest from the reviewed bytes; a size mismatch means the file changed.")
			}
			row.Present = result.Present
			row.HashOK = result.HashOK
			row.SizeOK = result.SizeOK
			if result.Present && result.HashOK && result.SizeOK && !sizeInvalid {
				report.VerifiedCount++
			}
		}
		report.Rows = append(report.Rows, row)
	}
	if secretLine := firstSecretLine(raw); secretLine > 0 {
		flag("artifacts-secret-value", "high", "possible secret value embedded in the artifact manifest", "Remove the value. Keep the artifact path and digest; the manifest must not become a second leak.")
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].Severity != report.Findings[j].Severity {
			return severityRank[report.Findings[i].Severity] > severityRank[report.Findings[j].Severity]
		}
		if report.Findings[i].Rule != report.Findings[j].Rule {
			return report.Findings[i].Rule < report.Findings[j].Rule
		}
		return report.Findings[i].Indicator < report.Findings[j].Indicator
	})
	sort.Slice(report.Rows, func(i, j int) bool { return report.Rows[i].ID < report.Rows[j].ID })
	report.Notes = []string{
		"artifact registry verification derived from Decepticon's offline registry/hash contract subset",
		"a matching digest proves the bytes match the manifest; it does not prove authorship, authorization, or that the artifact was reviewed",
	}
	if !report.Verified {
		report.Notes = append(report.Notes, "artifact bytes were not read; only the manifest schema was validated")
	}
	report.Verdict = "clear"
	if len(report.Findings) > 0 {
		report.Verdict = "actionable"
	}
	if len(report.Gaps) > 0 {
		report.Verdict = "incomplete"
	}
	return report
}

func parseArtifactManifest(raw string) (artifactManifest, error) {
	trimmed := strings.TrimSpace(raw)
	var manifest artifactManifest
	if err := json.Unmarshal([]byte(trimmed), &manifest); err != nil {
		return artifactManifest{}, err
	}
	if len(manifest.Artifacts) == 0 {
		var wrapper struct {
			Manifest artifactManifest `json:"manifest"`
		}
		if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil && len(wrapper.Manifest.Artifacts) > 0 {
			return wrapper.Manifest, nil
		}
	}
	return manifest, nil
}

func normalizeSHA256(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != 64 {
		return "", errors.New("sha256 must be 64 hex characters")
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", err
	}
	return value, nil
}

var (
	errArtifactSymlink   = errors.New("artifact is a symlink")
	errArtifactOversized = errors.New("artifact exceeds the offline size limit")
)

type artifactFileResult struct {
	Present bool
	HashOK  bool
	SizeOK  bool
}

func verifyArtifactFile(root, rel, expected string, size *int64) (artifactFileResult, error) {
	path := filepath.Join(root, filepath.FromSlash(rel))
	absRoot, _ := filepath.Abs(root)
	absPath, _ := filepath.Abs(path)
	within, err := filepath.Rel(absRoot, absPath)
	if err != nil || within == ".." || strings.HasPrefix(within, ".."+string(filepath.Separator)) || filepath.IsAbs(within) {
		return artifactFileResult{}, errors.New("artifact path escapes the workspace")
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return artifactFileResult{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return artifactFileResult{}, errArtifactSymlink
	}
	if !info.Mode().IsRegular() {
		return artifactFileResult{}, errors.New("artifact is not a regular file")
	}
	if info.Size() > maxArtifactBytes {
		return artifactFileResult{}, errArtifactOversized
	}
	file, err := os.Open(absPath)
	if err != nil {
		return artifactFileResult{}, err
	}
	defer file.Close()
	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(file, maxArtifactBytes+1))
	if err != nil {
		return artifactFileResult{}, err
	}
	if written > maxArtifactBytes {
		return artifactFileResult{}, errArtifactOversized
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	sizeOK := true
	if size != nil {
		sizeOK = *size >= 0 && written == *size
	}
	return artifactFileResult{
		Present: true, HashOK: actual == expected,
		SizeOK: sizeOK,
	}, nil
}
