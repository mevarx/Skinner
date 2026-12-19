package redteam

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mevarx/Skinner/internal/safetext"
	"github.com/mevarx/Skinner/internal/tools"
)

// Finding lifecycle statuses persisted in the engagement ledger.
const (
	StatusCandidate     = "candidate"
	StatusVerified      = "verified"
	StatusFalsePositive = "false_positive"
	StatusUnverified    = "unverified"
	StatusMitigated     = "mitigated"
)

var (
	reGateScore   = regexp.MustCompile(`questions_satisfied=(\d+)/7`)
	reLocLineSpan = regexp.MustCompile(`^line:(\d+)(?:-(\d+))?$`)
	reLocFileLine = regexp.MustCompile(`^(.+):(\d+)$`)
)

// LedgerFinding is one persisted engagement finding with provenance and
// verification state. Text fields are redacted before storage.
type LedgerFinding struct {
	ID             string    `json:"id"`
	Workspace      string    `json:"workspace"`
	Engagement     string    `json:"engagement"`
	SourceTool     string    `json:"source_tool"`
	Rule           string    `json:"rule"`
	Severity       string    `json:"severity"`
	Phase          string    `json:"phase,omitempty"`
	Technique      string    `json:"technique,omitempty"`
	Title          string    `json:"title,omitempty"`
	Indicator      string    `json:"indicator,omitempty"`
	Location       string    `json:"location,omitempty"`
	Remediation    string    `json:"remediation,omitempty"`
	EvidenceSHA256 string    `json:"evidence_sha256,omitempty"`
	Status         string    `json:"status"`
	GateScore      int       `json:"gate_score"`
	VerifierNotes  string    `json:"verifier_notes,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// LedgerQuery filters findings returned from the ledger.
type LedgerQuery struct {
	Workspace  string `json:"workspace,omitempty"`
	Engagement string `json:"engagement,omitempty"`
	Status     string `json:"status,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Technique  string `json:"technique,omitempty"`
	Phase      string `json:"phase,omitempty"`
	SourceTool string `json:"source_tool,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

// IngestSummary summarizes a bulk ingestion operation into the ledger.
type IngestSummary struct {
	Inserted   int      `json:"inserted"`
	Updated    int      `json:"updated"`
	Total      int      `json:"total"`
	FindingIDs []string `json:"finding_ids"`
}

// Ledger persists red-team findings and verification evidence in a local SQLite
// database using the same reliability and permission conventions as
// internal/session.
type Ledger struct {
	db *sql.DB
	mu sync.RWMutex
}

// NewLedger opens or creates the SQLite engagement finding ledger at dbPath.
func NewLedger(dbPath string) (*Ledger, error) {
	isMemory := dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:")
	if !isMemory {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("failed to create ledger directory %s: %w", dir, err)
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite ledger %s: %w", dbPath, err)
	}

	// Pin pool to one connection so per-connection pragmas stay active.
	db.SetMaxOpenConns(1)

	// busy_timeout must precede WAL mode transition.
	if _, err := db.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to set sqlite pragmas: %w", err)
	}
	if !isMemory {
		var walErr error
		for attempt := range 20 {
			if _, walErr = db.Exec(`PRAGMA journal_mode = WAL;`); walErr == nil {
				break
			}
			lower := strings.ToLower(walErr.Error())
			if !strings.Contains(lower, "locked") && !strings.Contains(lower, "busy") {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
		}
		if walErr != nil {
			db.Close()
			return nil, fmt.Errorf("failed to set sqlite pragmas: %w", walErr)
		}
	}
	if _, err := db.Exec(`
		PRAGMA foreign_keys = ON;
		PRAGMA synchronous = FULL;
	`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to set sqlite pragmas: %w", err)
	}

	if !isMemory {
		if err := os.Chmod(dbPath, 0o600); err != nil {
			db.Close()
			return nil, fmt.Errorf("failed to tighten ledger database permissions: %w", err)
		}
		for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
			if err := chmodLedgerIfExists(sidecar, 0o600); err != nil {
				db.Close()
				return nil, fmt.Errorf("failed to tighten ledger sidecar permissions: %w", err)
			}
		}
	}

	l := &Ledger{db: db}
	if err := l.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to migrate ledger schema: %w", err)
	}
	return l, nil
}

// Close closes the underlying SQLite database handle.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return nil
	}
	err := l.db.Close()
	l.db = nil
	return err
}

func chmodLedgerIfExists(path string, mode os.FileMode) error {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return os.Chmod(path, mode)
}

func (l *Ledger) migrate() error {
	const schema = `
	CREATE TABLE IF NOT EXISTS rt_findings (
		id TEXT PRIMARY KEY,
		fingerprint TEXT NOT NULL UNIQUE,
		workspace TEXT NOT NULL DEFAULT '',
		engagement TEXT NOT NULL DEFAULT '',
		source_tool TEXT NOT NULL DEFAULT '',
		rule TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT 'medium',
		phase TEXT NOT NULL DEFAULT '',
		technique TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL DEFAULT '',
		indicator TEXT NOT NULL DEFAULT '',
		location TEXT NOT NULL DEFAULT '',
		remediation TEXT NOT NULL DEFAULT '',
		evidence_sha256 TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'candidate',
		gate_score INTEGER NOT NULL DEFAULT 0,
		verifier_notes TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_rt_findings_scope_status ON rt_findings(workspace, engagement, status);
	CREATE INDEX IF NOT EXISTS idx_rt_findings_severity ON rt_findings(severity);
	CREATE INDEX IF NOT EXISTS idx_rt_findings_technique ON rt_findings(technique);
	`
	_, err := l.db.Exec(schema)
	return err
}

// RecordFinding validates, redacts, and upserts a finding by its deterministic
// fingerprint. On conflict, verified, false_positive, and mitigated statuses as
// well as existing gate_score and verifier_notes are preserved.
func (l *Ledger) RecordFinding(f LedgerFinding) (LedgerFinding, bool, error) {
	ws := normalizeLedgerWorkspace(f.Workspace)
	engagement := strings.TrimSpace(f.Engagement)
	sourceTool := strings.TrimSpace(f.SourceTool)
	rule := strings.TrimSpace(f.Rule)
	rawSeverity := strings.TrimSpace(f.Severity)
	severity := normalizeLedgerSeverity(rawSeverity)
	phase := strings.TrimSpace(f.Phase)
	technique := strings.TrimSpace(f.Technique)
	title := redactLedgerText(strings.TrimSpace(f.Title))
	indicator := redactLedgerText(strings.TrimSpace(f.Indicator))
	location := redactLedgerText(strings.TrimSpace(f.Location))
	remediation := redactLedgerText(strings.TrimSpace(f.Remediation))
	evidenceSHA := strings.TrimSpace(f.EvidenceSHA256)
	verifierNotes := redactLedgerText(strings.TrimSpace(f.VerifierNotes))

	rawStatus := strings.TrimSpace(f.Status)
	status, err := normalizeLedgerStatus(rawStatus)
	if err != nil {
		return LedgerFinding{}, false, err
	}

	fp := ledgerFingerprint(ws, engagement, sourceTool, rule, location, indicator)
	now := time.Now().UTC()

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return LedgerFinding{}, false, errors.New("ledger is closed")
	}

	existing, err := l.getByFingerprintLocked(fp)
	if err != nil {
		return LedgerFinding{}, false, err
	}

	if existing == nil {
		id, err := l.allocateFindingIDLocked(fp)
		if err != nil {
			return LedgerFinding{}, false, err
		}
		rec := LedgerFinding{
			ID:             id,
			Workspace:      ws,
			Engagement:     engagement,
			SourceTool:     sourceTool,
			Rule:           rule,
			Severity:       severity,
			Phase:          phase,
			Technique:      technique,
			Title:          title,
			Indicator:      indicator,
			Location:       location,
			Remediation:    remediation,
			EvidenceSHA256: evidenceSHA,
			Status:         status,
			GateScore:      f.GateScore,
			VerifierNotes:  verifierNotes,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		_, err = l.db.Exec(`
			INSERT INTO rt_findings (
				id, fingerprint, workspace, engagement, source_tool, rule,
				severity, phase, technique, title, indicator, location,
				remediation, evidence_sha256, status, gate_score,
				verifier_notes, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, fp, rec.Workspace, rec.Engagement, rec.SourceTool, rec.Rule,
			rec.Severity, rec.Phase, rec.Technique, rec.Title, rec.Indicator, rec.Location,
			rec.Remediation, rec.EvidenceSHA256, rec.Status, rec.GateScore,
			rec.VerifierNotes, rec.CreatedAt, rec.UpdatedAt,
		)
		if err != nil {
			return LedgerFinding{}, false, fmt.Errorf("failed to insert ledger finding: %w", err)
		}
		return rec, true, nil
	}

	merged := *existing
	if rawSeverity != "" {
		merged.Severity = severity
	}
	if phase != "" {
		merged.Phase = phase
	}
	if technique != "" {
		merged.Technique = technique
	}
	if title != "" {
		merged.Title = title
	}
	if remediation != "" {
		merged.Remediation = remediation
	}
	if evidenceSHA != "" {
		merged.EvidenceSHA256 = evidenceSHA
	}
	// Preserve terminal/verified review states and verifier fields on re-ingest.
	if !isProtectedLedgerStatus(merged.Status) && rawStatus != "" {
		merged.Status = status
	}
	merged.UpdatedAt = now

	_, err = l.db.Exec(`
		UPDATE rt_findings SET
			severity = ?, phase = ?, technique = ?, title = ?,
			remediation = ?, evidence_sha256 = ?, status = ?, updated_at = ?
		WHERE id = ?`,
		merged.Severity, merged.Phase, merged.Technique, merged.Title,
		merged.Remediation, merged.EvidenceSHA256, merged.Status, merged.UpdatedAt,
		merged.ID,
	)
	if err != nil {
		return LedgerFinding{}, false, fmt.Errorf("failed to update ledger finding %s: %w", merged.ID, err)
	}
	return merged, false, nil
}

// IngestReport ingests every Finding from a Report into the ledger.
func (l *Ledger) IngestReport(workspace, engagement string, report Report, evidenceSHA256 string) (IngestSummary, error) {
	summary := IngestSummary{FindingIDs: []string{}}
	sourceTool := strings.TrimSpace(report.Check)
	for _, f := range report.Findings {
		location := formatFindingLocation(f.Line, f.EndLine)
		rec, inserted, err := l.RecordFinding(LedgerFinding{
			Workspace:      workspace,
			Engagement:     engagement,
			SourceTool:     sourceTool,
			Rule:           f.Rule,
			Severity:       f.Severity,
			Phase:          f.Phase,
			Technique:      f.Technique,
			Title:          f.Rule,
			Indicator:      f.Indicator,
			Location:       location,
			Remediation:    f.Remediation,
			EvidenceSHA256: evidenceSHA256,
			Status:         StatusCandidate,
		})
		if err != nil {
			return summary, err
		}
		if inserted {
			summary.Inserted++
		} else {
			summary.Updated++
		}
		summary.Total++
		summary.FindingIDs = append(summary.FindingIDs, rec.ID)
	}
	return summary, nil
}

// IngestCodeScan ingests every hit from a CodeScanReport into the ledger.
func (l *Ledger) IngestCodeScan(workspace, engagement string, report CodeScanReport) (IngestSummary, error) {
	summary := IngestSummary{FindingIDs: []string{}}
	for _, hit := range report.Hits {
		pattern := codeSinkByKey(hit.Sink)
		rule := "codescan-" + hit.Sink
		location := fmt.Sprintf("%s:%d", hit.Path, hit.Line)
		indicator := fmt.Sprintf("%s:%d %s score=%s", hit.Path, hit.Line, hit.Sink, formatScore(hit.Score))
		if len(hit.Sources) > 0 {
			indicator += " sources=" + strings.Join(hit.Sources, ",")
		}
		rec, inserted, err := l.RecordFinding(LedgerFinding{
			Workspace:   workspace,
			Engagement:  engagement,
			SourceTool:  "codescan",
			Rule:        rule,
			Severity:    codeSeverity(hit.Score),
			Phase:       pattern.phase,
			Technique:   pattern.technique,
			Title:       rule,
			Indicator:   indicator,
			Location:    location,
			Remediation: pattern.remediation,
			Status:      StatusCandidate,
		})
		if err != nil {
			return summary, err
		}
		if inserted {
			summary.Inserted++
		} else {
			summary.Updated++
		}
		summary.Total++
		summary.FindingIDs = append(summary.FindingIDs, rec.ID)
	}
	return summary, nil
}

// VerifyFinding updates verification status, notes, and optional 7-question
// gate score without altering the finding's original rule or evidence_sha256.
func (l *Ledger) VerifyFinding(id, status, verifierNotes string, gateReport *Report) (LedgerFinding, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return LedgerFinding{}, errors.New("finding id is required")
	}
	normStatus := strings.ToLower(strings.TrimSpace(status))
	switch normStatus {
	case StatusVerified, StatusFalsePositive, StatusUnverified, StatusMitigated:
	default:
		return LedgerFinding{}, fmt.Errorf("invalid verification status %q: must be verified, false_positive, unverified, or mitigated", status)
	}

	notes := redactLedgerText(strings.TrimSpace(verifierNotes))
	hasGateScore := false
	gateScore := 0
	if gateReport != nil {
		if score, ok := extractGateScore(*gateReport); ok {
			hasGateScore = true
			gateScore = score
		}
	}

	now := time.Now().UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return LedgerFinding{}, errors.New("ledger is closed")
	}

	existing, err := l.getByIDLocked(id)
	if err != nil {
		return LedgerFinding{}, err
	}
	if existing == nil {
		return LedgerFinding{}, fmt.Errorf("finding %q not found", id)
	}

	existing.Status = normStatus
	existing.VerifierNotes = notes
	if hasGateScore {
		existing.GateScore = gateScore
	}
	existing.UpdatedAt = now

	_, err = l.db.Exec(`
		UPDATE rt_findings SET
			status = ?, gate_score = ?, verifier_notes = ?, updated_at = ?
		WHERE id = ?`,
		existing.Status, existing.GateScore, existing.VerifierNotes, existing.UpdatedAt, existing.ID,
	)
	if err != nil {
		return LedgerFinding{}, fmt.Errorf("failed to verify finding %s: %w", id, err)
	}
	return *existing, nil
}

// Query returns ledger findings matching q ordered by severity rank desc then
// updated_at desc.
func (l *Ledger) Query(q LedgerQuery) ([]LedgerFinding, error) {
	var clauses []string
	var args []any

	if ws := normalizeLedgerWorkspace(q.Workspace); ws != "" {
		clauses = append(clauses, "workspace = ?")
		args = append(args, ws)
	}
	if eng := strings.TrimSpace(q.Engagement); eng != "" {
		clauses = append(clauses, "engagement = ?")
		args = append(args, eng)
	}
	if st := strings.ToLower(strings.TrimSpace(q.Status)); st != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, st)
	}
	if sev := strings.ToLower(strings.TrimSpace(q.Severity)); sev != "" {
		clauses = append(clauses, "LOWER(severity) = ?")
		args = append(args, sev)
	}
	if tech := strings.TrimSpace(q.Technique); tech != "" {
		clauses = append(clauses, "technique = ?")
		args = append(args, tech)
	}
	if phase := strings.TrimSpace(q.Phase); phase != "" {
		clauses = append(clauses, "phase = ?")
		args = append(args, phase)
	}
	if src := strings.TrimSpace(q.SourceTool); src != "" {
		clauses = append(clauses, "source_tool = ?")
		args = append(args, src)
	}

	var b strings.Builder
	b.WriteString(`SELECT id, workspace, engagement, source_tool, rule, severity, phase, technique,
		title, indicator, location, remediation, evidence_sha256, status, gate_score,
		verifier_notes, created_at, updated_at
		FROM rt_findings`)
	if len(clauses) > 0 {
		b.WriteString(" WHERE ")
		b.WriteString(strings.Join(clauses, " AND "))
	}
	b.WriteString(` ORDER BY CASE LOWER(severity)
		WHEN 'critical' THEN 5
		WHEN 'high' THEN 4
		WHEN 'medium' THEN 3
		WHEN 'low' THEN 2
		WHEN 'info' THEN 1
		ELSE 0
	END DESC, updated_at DESC, id ASC`)
	if q.Limit > 0 {
		b.WriteString(" LIMIT ?")
		args = append(args, q.Limit)
	}

	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.db == nil {
		return nil, errors.New("ledger is closed")
	}

	rows, err := l.db.Query(b.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query ledger findings: %w", err)
	}
	defer rows.Close()

	out := []LedgerFinding{}
	for rows.Next() {
		rec, err := scanLedgerFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate ledger findings: %w", err)
	}
	return out, nil
}

// Get returns the finding with the given ID, or (nil, nil) if not found.
func (l *Ledger) Get(id string) (*LedgerFinding, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.db == nil {
		return nil, errors.New("ledger is closed")
	}
	return l.getByIDLocked(id)
}

func (l *Ledger) getByIDLocked(id string) (*LedgerFinding, error) {
	row := l.db.QueryRow(`SELECT id, workspace, engagement, source_tool, rule, severity, phase, technique,
		title, indicator, location, remediation, evidence_sha256, status, gate_score,
		verifier_notes, created_at, updated_at
		FROM rt_findings WHERE id = ?`, id)
	rec, err := scanLedgerFinding(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to load ledger finding %s: %w", id, err)
	}
	return &rec, nil
}

func (l *Ledger) getByFingerprintLocked(fp string) (*LedgerFinding, error) {
	row := l.db.QueryRow(`SELECT id, workspace, engagement, source_tool, rule, severity, phase, technique,
		title, indicator, location, remediation, evidence_sha256, status, gate_score,
		verifier_notes, created_at, updated_at
		FROM rt_findings WHERE fingerprint = ?`, fp)
	rec, err := scanLedgerFinding(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to load ledger finding by fingerprint: %w", err)
	}
	return &rec, nil
}

func (l *Ledger) allocateFindingIDLocked(fp string) (string, error) {
	candidate := "RT-" + fp[:8]
	existing, err := l.getByIDLocked(candidate)
	if err != nil {
		return "", err
	}
	if existing == nil {
		return candidate, nil
	}
	var buf [4]byte
	for range 16 {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("failed to generate finding id: %w", err)
		}
		candidate = "RT-" + hex.EncodeToString(buf[:])
		existing, err = l.getByIDLocked(candidate)
		if err != nil {
			return "", err
		}
		if existing == nil {
			return candidate, nil
		}
	}
	return "", errors.New("could not allocate unique finding id")
}

type ledgerScanner interface {
	Scan(dest ...any) error
}

func scanLedgerFinding(s ledgerScanner) (LedgerFinding, error) {
	var rec LedgerFinding
	err := s.Scan(
		&rec.ID, &rec.Workspace, &rec.Engagement, &rec.SourceTool, &rec.Rule,
		&rec.Severity, &rec.Phase, &rec.Technique, &rec.Title, &rec.Indicator,
		&rec.Location, &rec.Remediation, &rec.EvidenceSHA256, &rec.Status,
		&rec.GateScore, &rec.VerifierNotes, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return LedgerFinding{}, err
	}
	return rec, nil
}

// ExportMarkdown renders ledger findings as a sanitized Markdown report with
// Summary, Verified Findings, Candidate / Unverified Findings, and Defender
// Handoff sections. Raw secrets are never emitted.
func ExportMarkdown(findings []LedgerFinding, engagement string) string {
	var b strings.Builder
	cleanEng := sanitizeExportText(engagement)
	if cleanEng != "" {
		b.WriteString("# Engagement Findings: " + cleanEng + "\n\n")
	} else {
		b.WriteString("# Engagement Findings\n\n")
	}

	var verified, candidateOrUnverified, handoff []LedgerFinding
	statusCounts := make(map[string]int)
	severityCounts := make(map[string]int)
	ttpSet := make(map[string]struct{})

	for _, f := range findings {
		statusCounts[f.Status]++
		severityCounts[strings.ToLower(f.Severity)]++
		if f.Technique != "" {
			ttpSet[sanitizeExportText(f.Technique)] = struct{}{}
		}
		switch f.Status {
		case StatusVerified:
			verified = append(verified, f)
			handoff = append(handoff, f)
		case StatusCandidate, StatusUnverified:
			candidateOrUnverified = append(candidateOrUnverified, f)
			if strings.TrimSpace(f.Remediation) != "" {
				handoff = append(handoff, f)
			}
		default:
			candidateOrUnverified = append(candidateOrUnverified, f)
		}
	}

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- **Total findings**: %d\n", len(findings))
	fmt.Fprintf(&b, "- **By status**: verified=%d, candidate=%d, unverified=%d, mitigated=%d, false_positive=%d\n",
		statusCounts[StatusVerified], statusCounts[StatusCandidate], statusCounts[StatusUnverified],
		statusCounts[StatusMitigated], statusCounts[StatusFalsePositive])
	fmt.Fprintf(&b, "- **By severity**: critical=%d, high=%d, medium=%d, low=%d, info=%d\n",
		severityCounts["critical"], severityCounts["high"], severityCounts["medium"],
		severityCounts["low"], severityCounts["info"])
	if len(ttpSet) > 0 {
		b.WriteString("- **TTPs**: " + strings.Join(sortedKeys(ttpSet), ", ") + "\n")
	}
	b.WriteString("\n")

	b.WriteString("## Verified Findings\n\n")
	if len(verified) == 0 {
		b.WriteString("No verified findings recorded.\n\n")
	} else {
		for _, f := range verified {
			writeMarkdownFinding(&b, f)
		}
	}

	b.WriteString("## Candidate / Unverified Findings\n\n")
	if len(candidateOrUnverified) == 0 {
		b.WriteString("No candidate or unverified findings recorded.\n\n")
	} else {
		for _, f := range candidateOrUnverified {
			writeMarkdownFinding(&b, f)
		}
	}

	b.WriteString("## Defender Handoff\n\n")
	if len(handoff) == 0 {
		b.WriteString("No remediation actions recorded.\n")
	} else {
		for _, f := range handoff {
			rem := sanitizeExportText(f.Remediation)
			if rem == "" {
				rem = "Review evidence and confirm containment."
			}
			line := fmt.Sprintf("- **%s** (`%s`, %s",
				sanitizeExportText(f.ID),
				sanitizeExportText(f.Rule),
				sanitizeExportText(f.Status),
			)
			if f.Location != "" {
				line += ", `" + sanitizeExportText(f.Location) + "`"
			}
			if f.Technique != "" {
				line += ", " + sanitizeExportText(f.Technique)
			}
			line += "): " + rem + "\n"
			b.WriteString(line)
		}
	}
	return b.String()
}

func writeMarkdownFinding(b *strings.Builder, f LedgerFinding) {
	title := sanitizeExportText(f.Title)
	if title == "" {
		title = sanitizeExportText(f.Rule)
	}
	fmt.Fprintf(b, "### %s — %s\n\n", sanitizeExportText(f.ID), title)
	fmt.Fprintf(b, "- **Severity**: %s | **Status**: %s | **Source**: `%s` | **Rule**: `%s`\n",
		sanitizeExportText(f.Severity),
		sanitizeExportText(f.Status),
		sanitizeExportText(f.SourceTool),
		sanitizeExportText(f.Rule),
	)
	if f.Phase != "" || f.Technique != "" {
		fmt.Fprintf(b, "- **Phase**: %s | **Technique**: %s\n",
			sanitizeExportText(f.Phase),
			sanitizeExportText(f.Technique),
		)
	}
	if f.Location != "" {
		fmt.Fprintf(b, "- **Location**: `%s`\n", sanitizeExportText(f.Location))
	}
	if f.Indicator != "" {
		fmt.Fprintf(b, "- **Indicator**: %s\n", sanitizeExportText(f.Indicator))
	}
	if f.GateScore > 0 {
		fmt.Fprintf(b, "- **Gate Score**: %d/7\n", f.GateScore)
	}
	if f.EvidenceSHA256 != "" {
		fmt.Fprintf(b, "- **Evidence SHA-256**: `%s`\n", sanitizeExportText(f.EvidenceSHA256))
	}
	if f.VerifierNotes != "" {
		fmt.Fprintf(b, "- **Verifier Notes**: %s\n", sanitizeExportText(f.VerifierNotes))
	}
	if f.Remediation != "" {
		fmt.Fprintf(b, "- **Remediation**: %s\n", sanitizeExportText(f.Remediation))
	}
	b.WriteString("\n")
}

// ExportSARIF serializes ledger findings as self-contained SARIF v2.1.0 JSON
// using only the standard library encoding/json package.
func ExportSARIF(findings []LedgerFinding) ([]byte, error) {
	type sarifMessage struct {
		Text string `json:"text"`
	}
	type sarifDefaultConfig struct {
		Level string `json:"level"`
	}
	type sarifRule struct {
		ID                   string             `json:"id"`
		Name                 string             `json:"name,omitempty"`
		ShortDescription     sarifMessage       `json:"shortDescription"`
		DefaultConfiguration sarifDefaultConfig `json:"defaultConfiguration"`
		Properties           map[string]any     `json:"properties,omitempty"`
	}
	type sarifArtifactLocation struct {
		URI string `json:"uri"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine,omitempty"`
		EndLine   int `json:"endLine,omitempty"`
	}
	type sarifPhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
		Region           *sarifRegion          `json:"region,omitempty"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string          `json:"ruleId"`
		Level      string          `json:"level"`
		Message    sarifMessage    `json:"message"`
		Locations  []sarifLocation `json:"locations,omitempty"`
		Properties map[string]any  `json:"properties,omitempty"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}

	rulesByID := make(map[string]sarifRule)
	ruleOrder := make([]string, 0)
	results := make([]sarifResult, 0, len(findings))

	for _, f := range findings {
		ruleID := sanitizeExportText(f.Rule)
		if ruleID == "" {
			ruleID = "redteam-finding"
		}
		level := ledgerSARIFLevel(f.Severity)
		if _, exists := rulesByID[ruleID]; !exists {
			desc := sanitizeExportText(f.Title)
			if desc == "" {
				desc = ruleID
			}
			props := map[string]any{}
			if f.Technique != "" {
				props["technique"] = sanitizeExportText(f.Technique)
			}
			if f.Phase != "" {
				props["phase"] = sanitizeExportText(f.Phase)
			}
			rulesByID[ruleID] = sarifRule{
				ID:                   ruleID,
				Name:                 ruleID,
				ShortDescription:     sarifMessage{Text: desc},
				DefaultConfiguration: sarifDefaultConfig{Level: level},
				Properties:           props,
			}
			ruleOrder = append(ruleOrder, ruleID)
		}

		msgText := sanitizeExportText(f.Indicator)
		if msgText == "" {
			msgText = sanitizeExportText(f.Title)
		}
		if msgText == "" {
			msgText = ruleID
		}
		if rem := sanitizeExportText(f.Remediation); rem != "" {
			msgText += " — " + rem
		}

		res := sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: msgText},
			Properties: map[string]any{
				"id":              sanitizeExportText(f.ID),
				"status":          sanitizeExportText(f.Status),
				"severity":        sanitizeExportText(f.Severity),
				"phase":           sanitizeExportText(f.Phase),
				"technique":       sanitizeExportText(f.Technique),
				"source_tool":     sanitizeExportText(f.SourceTool),
				"engagement":      sanitizeExportText(f.Engagement),
				"gate_score":      f.GateScore,
				"evidence_sha256": sanitizeExportText(f.EvidenceSHA256),
			},
		}
		if loc, ok := parseSARIFLocation(f.Location); ok {
			var region *sarifRegion
			if loc.startLine > 0 {
				region = &sarifRegion{StartLine: loc.startLine}
				if loc.endLine >= loc.startLine && loc.endLine > 0 {
					region.EndLine = loc.endLine
				}
			}
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: sanitizeExportText(loc.uri)},
					Region:           region,
				},
			}}
		}
		results = append(results, res)
	}

	sort.Strings(ruleOrder)
	rules := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, rulesByID[id])
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "skinner-redteam",
					InformationURI: "https://github.com/mevarx/Skinner",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

type parsedSARIFLoc struct {
	uri       string
	startLine int
	endLine   int
}

func parseSARIFLocation(raw string) (parsedSARIFLoc, bool) {
	loc := strings.TrimSpace(raw)
	if loc == "" {
		return parsedSARIFLoc{}, false
	}
	if m := reLocLineSpan.FindStringSubmatch(loc); m != nil {
		start, _ := strconv.Atoi(m[1])
		end := 0
		if m[2] != "" {
			end, _ = strconv.Atoi(m[2])
		}
		return parsedSARIFLoc{uri: "evidence", startLine: start, endLine: end}, true
	}
	if m := reLocFileLine.FindStringSubmatch(loc); m != nil {
		line, _ := strconv.Atoi(m[2])
		return parsedSARIFLoc{uri: filepath.ToSlash(m[1]), startLine: line}, true
	}
	return parsedSARIFLoc{uri: filepath.ToSlash(loc)}, true
}

func ledgerSARIFLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func extractGateScore(report Report) (int, bool) {
	for _, note := range report.Notes {
		m := reGateScore.FindStringSubmatch(note)
		if m == nil {
			continue
		}
		score, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		if score < 0 {
			score = 0
		}
		if score > 7 {
			score = 7
		}
		return score, true
	}
	return 0, false
}

func formatFindingLocation(line, endLine int) string {
	if line <= 0 {
		return ""
	}
	if endLine > line {
		return fmt.Sprintf("line:%d-%d", line, endLine)
	}
	return fmt.Sprintf("line:%d", line)
}

func ledgerFingerprint(workspace, engagement, sourceTool, rule, location, indicator string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		workspace, engagement, sourceTool, rule, location, indicator,
	}, "|")))
	return hex.EncodeToString(h[:])
}

func normalizeLedgerWorkspace(ws string) string {
	trimmed := strings.TrimSpace(ws)
	if trimmed == "" {
		return ""
	}
	cleaned := filepath.Clean(trimmed)
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = filepath.Clean(abs)
	}
	if runtime.GOOS == "windows" {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned
}

func normalizeLedgerSeverity(sev string) string {
	s := strings.ToLower(strings.TrimSpace(sev))
	if s == "" {
		return "medium"
	}
	if s == "informational" {
		return "info"
	}
	return s
}

func normalizeLedgerStatus(status string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" {
		return StatusCandidate, nil
	}
	switch s {
	case StatusCandidate, StatusVerified, StatusFalsePositive, StatusUnverified, StatusMitigated:
		return s, nil
	default:
		return "", fmt.Errorf("invalid finding status %q", status)
	}
}

func isProtectedLedgerStatus(status string) bool {
	switch status {
	case StatusVerified, StatusFalsePositive, StatusMitigated:
		return true
	default:
		return false
	}
}

func redactLedgerText(s string) string {
	if s == "" {
		return ""
	}
	redacted, _ := tools.RedactToolOutput(s)
	return redacted
}

func sanitizeExportText(s string) string {
	return safetext.Sanitize(redactLedgerText(s))
}
