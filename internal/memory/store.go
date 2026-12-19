package memory

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/mevarx/Skinner/internal/safetext"
	"github.com/mevarx/Skinner/internal/tools"
)

const (
	ScopeWorkspace = "workspace"
	ScopeGlobal    = "global"

	KindFact       = "fact"
	KindPreference = "preference"
	KindLesson     = "lesson"
	KindPlaybook   = "playbook"
	KindFinding    = "finding"

	MaxTitleBytes      = 200
	MaxContentBytes    = 2048
	MaxTagsBytes       = 256
	DefaultRecallLimit = 6
	MaxRecallLimit     = 30
	DefaultPromptBytes = 3072

	defaultConfidence   = 0.70
	minConfidence       = 0.05
	maxConfidence       = 1.0
	redactedPlaceholder = "***REDACTED***"
)

var (
	bearerTokenRe = regexp.MustCompile(`(?i)\b(bearer\s+)([^\s"',;]{6,})`)
	validKinds    = map[string]bool{
		KindFact:       true,
		KindPreference: true,
		KindLesson:     true,
		KindPlaybook:   true,
		KindFinding:    true,
	}
)

// Record represents a persisted memory entry.
type Record struct {
	ID            string     `json:"id"`
	Scope         string     `json:"scope"`
	Workspace     string     `json:"workspace,omitempty"`
	Kind          string     `json:"kind"`
	Title         string     `json:"title"`
	Content       string     `json:"content"`
	Tags          []string   `json:"tags,omitempty"`
	Confidence    float64    `json:"confidence"`
	UseCount      int        `json:"use_count"`
	HelpfulCount  int        `json:"helpful_count"`
	HarmfulCount  int        `json:"harmful_count"`
	SourceSession string     `json:"source_session,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	Archived      bool       `json:"archived,omitempty"`
}

// SaveInput contains fields accepted by Store.Save.
type SaveInput struct {
	Scope         string   `json:"scope,omitempty"`
	Workspace     string   `json:"workspace,omitempty"`
	Kind          string   `json:"kind,omitempty"`
	Title         string   `json:"title"`
	Content       string   `json:"content"`
	Tags          []string `json:"tags,omitempty"`
	Confidence    float64  `json:"confidence,omitempty"`
	SourceSession string   `json:"source_session,omitempty"`
}

// RecallOptions configures Store.Recall scoring and filtering.
type RecallOptions struct {
	Workspace       string   `json:"workspace,omitempty"`
	Query           string   `json:"query,omitempty"`
	Scope           string   `json:"scope,omitempty"`
	Kinds           []string `json:"kinds,omitempty"`
	Limit           int      `json:"limit,omitempty"`
	IncludeFallback bool     `json:"include_fallback,omitempty"`
}

// Stats summarizes memory store usage and counts.
type Stats struct {
	Total           int            `json:"total"`
	Active          int            `json:"active"`
	Archived        int            `json:"archived"`
	WorkspaceActive int            `json:"workspace_active"`
	GlobalActive    int            `json:"global_active"`
	ByKind          map[string]int `json:"by_kind"`
	TotalUses       int            `json:"total_uses"`
	TotalHelpful    int            `json:"total_helpful"`
	TotalHarmful    int            `json:"total_harmful"`
}

// Store persists Skinner memories in a pure-Go SQLite database.
type Store struct {
	db *sql.DB
	mu sync.RWMutex
}

// NewStore opens or creates a SQLite memory database at dbPath.
func NewStore(dbPath string) (*Store, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create memory directory %s: %w", dir, err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database %s: %w", dbPath, err)
	}

	// Pin the pool to one connection: pragmas are per-connection, so a second
	// pooled connection would run without foreign_keys or busy_timeout.
	db.SetMaxOpenConns(1)

	// busy_timeout must precede the WAL switch: entering WAL needs the EXCLUSIVE
	// lock that contends most, so the wait itself stays bounded by the timeout.
	if _, err := db.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to set sqlite pragmas: %w", err)
	}
	var walErr error
	for attempt := range 20 {
		if _, walErr = db.Exec(`PRAGMA journal_mode = WAL;`); walErr == nil {
			break
		}
		if !strings.Contains(strings.ToLower(walErr.Error()), "locked") && !strings.Contains(strings.ToLower(walErr.Error()), "busy") {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
	}
	if walErr != nil {
		db.Close()
		return nil, fmt.Errorf("failed to set sqlite pragmas: %w", walErr)
	}
	if _, err := db.Exec(`
		PRAGMA foreign_keys = ON;
		PRAGMA synchronous = FULL;
	`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to set sqlite pragmas: %w", err)
	}

	// SECURITY: memories may contain engagement notes or operational context,
	// so restrict the database and its WAL sidecars to owner read/write only.
	if err := os.Chmod(dbPath, 0o600); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to tighten memory database permissions: %w", err)
	}
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if err := chmodIfExists(sidecar, 0o600); err != nil {
			db.Close()
			return nil, fmt.Errorf("failed to tighten memory database permissions: %w", err)
		}
	}

	store := &Store{db: db}
	if err := store.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to run memory migrations: %w", err)
	}

	return store, nil
}

func chmodIfExists(path string, mode os.FileMode) error {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return os.Chmod(path, mode)
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS memories (
		id TEXT PRIMARY KEY,
		fingerprint TEXT NOT NULL,
		scope TEXT NOT NULL,
		workspace TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL,
		title TEXT NOT NULL,
		content TEXT NOT NULL,
		tags_json TEXT NOT NULL DEFAULT '[]',
		confidence REAL NOT NULL DEFAULT 0.70,
		use_count INTEGER NOT NULL DEFAULT 0,
		helpful_count INTEGER NOT NULL DEFAULT 0,
		harmful_count INTEGER NOT NULL DEFAULT 0,
		source_session TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		last_used_at DATETIME,
		archived INTEGER NOT NULL DEFAULT 0
	);

	CREATE INDEX IF NOT EXISTS idx_memories_active_scope ON memories(archived, scope, workspace);
	CREATE INDEX IF NOT EXISTS idx_memories_fingerprint ON memories(fingerprint);
	CREATE INDEX IF NOT EXISTS idx_memories_updated ON memories(updated_at DESC);
	`
	_, err := s.db.Exec(schema)
	return err
}

// Close closes the underlying SQLite database.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// NormalizeWorkspace canonicalizes a workspace path for equality checks:
// absolute, cleaned, and lowercased on Windows. Empty remains empty.
func NormalizeWorkspace(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	path = filepath.Clean(path)
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return path
}

func redactText(s string) string {
	if s == "" {
		return ""
	}
	out, _ := tools.RedactToolOutput(s)
	out = bearerTokenRe.ReplaceAllStringFunc(out, func(match string) string {
		idx := bearerTokenRe.FindStringSubmatchIndex(match)
		if idx == nil || idx[4] < 0 || idx[5] < 0 {
			return match
		}
		return match[:idx[4]] + redactedPlaceholder + match[idx[5]:]
	})
	return out
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for i, r := range s {
		size := utf8.RuneLen(r)
		if i+size > maxBytes {
			break
		}
		end = i + size
	}
	return s[:end]
}

func normalizeTags(raw []string, maxBytes int) []string {
	if len(raw) == 0 || maxBytes <= 2 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		tag := strings.ToLower(strings.TrimSpace(redactText(t)))
		if tag == "" {
			continue
		}
		tag = truncateUTF8(tag, maxBytes)
		if seen[tag] {
			continue
		}
		candidate := append(out, tag)
		encoded, err := json.Marshal(candidate)
		if err != nil || len(encoded) > maxBytes {
			break
		}
		seen[tag] = true
		out = candidate
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeTags(existing, incoming []string, maxBytes int) []string {
	combined := make([]string, 0, len(existing)+len(incoming))
	combined = append(combined, existing...)
	combined = append(combined, incoming...)
	return normalizeTags(combined, maxBytes)
}

func encodeTags(tags []string) string {
	if len(tags) == 0 {
		return "[]"
	}
	b, err := json.Marshal(tags)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func decodeTags(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil
	}
	var tags []string
	if err := json.Unmarshal([]byte(raw), &tags); err != nil {
		return nil
	}
	if len(tags) == 0 {
		return nil
	}
	return tags
}

func computeFingerprint(scope, workspace, kind, title string) string {
	key := scope + "|" + NormalizeWorkspace(workspace) + "|" + kind + "|" + strings.ToLower(strings.TrimSpace(title))
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func generateID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "MEM-" + hex.EncodeToString(b[:]), nil
}

func normalizeScopeForWrite(scope, workspace string) (string, string, error) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		if workspace != "" {
			scope = ScopeWorkspace
		} else {
			scope = ScopeGlobal
		}
	}
	switch scope {
	case ScopeWorkspace:
		return scope, workspace, nil
	case ScopeGlobal:
		return scope, "", nil
	default:
		return "", "", fmt.Errorf("invalid memory scope %q (expected %q or %q)", scope, ScopeWorkspace, ScopeGlobal)
	}
}

func normalizeKind(kind string) (string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		return KindFact, nil
	}
	if !validKinds[kind] {
		return "", fmt.Errorf("invalid memory kind %q", kind)
	}
	return kind, nil
}

func clampConfidence(c float64) float64 {
	if math.IsNaN(c) || math.IsInf(c, 0) || c <= 0 {
		return defaultConfidence
	}
	if c < minConfidence {
		return minConfidence
	}
	if c > maxConfidence {
		return maxConfidence
	}
	return c
}

// Save validates, redacts, bounds, and upserts a memory record by fingerprint.
func (s *Store) Save(in SaveInput) (Record, error) {
	workspace := NormalizeWorkspace(in.Workspace)
	scope, workspace, err := normalizeScopeForWrite(in.Scope, workspace)
	if err != nil {
		return Record{}, err
	}
	kind, err := normalizeKind(in.Kind)
	if err != nil {
		return Record{}, err
	}

	title := truncateUTF8(strings.TrimSpace(redactText(in.Title)), MaxTitleBytes)
	content := truncateUTF8(strings.TrimSpace(redactText(in.Content)), MaxContentBytes)
	if title == "" {
		return Record{}, fmt.Errorf("memory title is required")
	}
	if content == "" {
		return Record{}, fmt.Errorf("memory content is required")
	}

	tags := normalizeTags(in.Tags, MaxTagsBytes)
	conf := clampConfidence(in.Confidence)
	sourceSession := strings.TrimSpace(redactText(in.SourceSession))
	fp := computeFingerprint(scope, workspace, kind, title)
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return Record{}, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	var existingID, existingTagsJSON, existingSource string
	var existingConf float64
	err = tx.QueryRow(`
		SELECT id, tags_json, confidence, source_session
		FROM memories
		WHERE fingerprint = ?
		ORDER BY updated_at DESC
		LIMIT 1
	`, fp).Scan(&existingID, &existingTagsJSON, &existingConf, &existingSource)

	var targetID string
	switch err {
	case nil:
		targetID = existingID
		mergedTags := mergeTags(decodeTags(existingTagsJSON), tags, MaxTagsBytes)
		nextConf := math.Min(maxConfidence, existingConf+0.03)
		nextSource := existingSource
		if sourceSession != "" {
			nextSource = sourceSession
		}
		if _, err := tx.Exec(`
			UPDATE memories
			SET content = ?, tags_json = ?, confidence = ?, source_session = ?, archived = 0, updated_at = ?
			WHERE id = ?
		`, content, encodeTags(mergedTags), nextConf, nextSource, now, targetID); err != nil {
			return Record{}, fmt.Errorf("failed to update memory %s: %w", targetID, err)
		}
	case sql.ErrNoRows:
		targetID, err = generateID()
		if err != nil {
			return Record{}, fmt.Errorf("failed to generate memory id: %w", err)
		}
		if _, err := tx.Exec(`
			INSERT INTO memories (
				id, fingerprint, scope, workspace, kind, title, content, tags_json,
				confidence, use_count, helpful_count, harmful_count, source_session,
				created_at, updated_at, last_used_at, archived
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?, ?, NULL, 0)
		`, targetID, fp, scope, workspace, kind, title, content, encodeTags(tags), conf, sourceSession, now, now); err != nil {
			return Record{}, fmt.Errorf("failed to insert memory: %w", err)
		}
	default:
		return Record{}, fmt.Errorf("failed to look up memory fingerprint: %w", err)
	}

	rec, err := getRecordTx(tx, targetID)
	if err != nil {
		return Record{}, err
	}
	if err := tx.Commit(); err != nil {
		return Record{}, fmt.Errorf("failed to commit memory save: %w", err)
	}
	return *rec, nil
}

// Recall retrieves active memories ranked by relevance, locality, quality, and recency.
func (s *Store) Recall(opts RecallOptions) ([]Record, error) {
	workspace := NormalizeWorkspace(opts.Workspace)
	scope := strings.ToLower(strings.TrimSpace(opts.Scope))

	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultRecallLimit
	}
	if limit > MaxRecallLimit {
		limit = MaxRecallLimit
	}

	where := []string{"archived = 0"}
	var args []any

	switch scope {
	case "", "all":
		if workspace != "" {
			where = append(where, "(scope = ? OR (scope = ? AND workspace = ?))")
			args = append(args, ScopeGlobal, ScopeWorkspace, workspace)
		} else {
			where = append(where, "scope = ?")
			args = append(args, ScopeGlobal)
		}
	case ScopeWorkspace:
		if workspace == "" {
			return nil, nil
		}
		where = append(where, "scope = ? AND workspace = ?")
		args = append(args, ScopeWorkspace, workspace)
	case ScopeGlobal:
		where = append(where, "scope = ?")
		args = append(args, ScopeGlobal)
	default:
		return nil, fmt.Errorf("invalid recall scope %q", opts.Scope)
	}

	var kinds []string
	for _, k := range opts.Kinds {
		nk, err := normalizeKind(k)
		if err != nil {
			return nil, err
		}
		kinds = append(kinds, nk)
	}
	if len(kinds) > 0 {
		placeholders := make([]string, len(kinds))
		for i, k := range kinds {
			placeholders[i] = "?"
			args = append(args, k)
		}
		where = append(where, "kind IN ("+strings.Join(placeholders, ",")+")")
	}

	querySQL := `
		SELECT id, scope, workspace, kind, title, content, tags_json, confidence,
			use_count, helpful_count, harmful_count, source_session,
			created_at, updated_at, last_used_at, archived
		FROM memories
		WHERE ` + strings.Join(where, " AND ")

	s.mu.RLock()
	rows, err := s.db.Query(querySQL, args...)
	if err != nil {
		s.mu.RUnlock()
		return nil, fmt.Errorf("failed to query memories: %w", err)
	}
	records, err := scanRecords(rows)
	rows.Close()
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	trimmedQuery := strings.TrimSpace(opts.Query)
	queryLower := strings.ToLower(trimmedQuery)
	queryTokens := tokenize(trimmedQuery)
	now := time.Now().UTC()

	type scored struct {
		rec     Record
		matched bool
		score   float64
	}
	candidates := make([]scored, 0, len(records))
	for _, rec := range records {
		locality := 0.0
		if rec.Scope == ScopeWorkspace && workspace != "" && rec.Workspace == workspace {
			locality = 0.35
		}
		quality := rec.Confidence * (1 + 0.15*math.Log1p(float64(rec.HelpfulCount))) / (1 + 0.35*math.Log1p(float64(rec.HarmfulCount)))
		daysSinceUpdate := now.Sub(rec.UpdatedAt).Hours() / 24.0
		if daysSinceUpdate < 0 {
			daysSinceUpdate = 0
		}
		recency := math.Exp(-daysSinceUpdate / 60.0)

		if trimmedQuery == "" {
			candidates = append(candidates, scored{
				rec:     rec,
				matched: true,
				score:   (1.0 + locality) * quality * recency,
			})
			continue
		}

		titleLower := strings.ToLower(rec.Title)
		tagsText := strings.ToLower(strings.Join(rec.Tags, " "))
		contentLower := strings.ToLower(rec.Content)

		titleTokens := tokenSet(rec.Title)
		tagTokens := tokenSet(tagsText)
		contentTokens := tokenSet(rec.Content)

		textScore := 0.0
		for _, tok := range queryTokens {
			if titleTokens[tok] {
				textScore += 3.0
			}
			if tagTokens[tok] {
				textScore += 2.5
			}
			if contentTokens[tok] {
				textScore += 1.0
			}
		}
		if len(queryLower) >= 2 {
			if strings.Contains(titleLower, queryLower) {
				textScore += 2.0
			}
			if strings.Contains(tagsText, queryLower) {
				textScore += 1.5
			}
			if strings.Contains(contentLower, queryLower) {
				textScore += 0.75
			}
		}

		matched := textScore > 0
		if !matched && !opts.IncludeFallback {
			continue
		}

		var totalScore float64
		if matched {
			totalScore = (textScore + locality) * quality * recency
		} else {
			totalScore = (1.0 + locality) * quality * recency
		}
		candidates = append(candidates, scored{
			rec:     rec,
			matched: matched,
			score:   totalScore,
		})
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].matched != candidates[j].matched {
			return candidates[i].matched
		}
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		if !candidates[i].rec.UpdatedAt.Equal(candidates[j].rec.UpdatedAt) {
			return candidates[i].rec.UpdatedAt.After(candidates[j].rec.UpdatedAt)
		}
		return candidates[i].rec.ID < candidates[j].rec.ID
	})

	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	out := make([]Record, len(candidates))
	for i, c := range candidates {
		out[i] = c.rec
	}
	return out, nil
}

// RecordOutcome updates usage statistics and confidence for the given memory IDs.
func (s *Store) RecordOutcome(ids []string, helpful bool) error {
	seen := make(map[string]bool, len(ids))
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return nil
	}

	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	for _, id := range unique {
		if helpful {
			if _, err := tx.Exec(`
				UPDATE memories
				SET use_count = use_count + 1,
					helpful_count = helpful_count + 1,
					confidence = MIN(1.0, confidence + 0.05),
					last_used_at = ?,
					updated_at = ?
				WHERE id = ?
			`, now, now, id); err != nil {
				return fmt.Errorf("failed to record helpful outcome for %s: %w", id, err)
			}
			continue
		}
		if _, err := tx.Exec(`
			UPDATE memories
			SET use_count = use_count + 1,
				harmful_count = harmful_count + 1,
				confidence = MAX(0.05, confidence - 0.12),
				archived = CASE
					WHEN MAX(0.05, confidence - 0.12) <= 0.15 AND (harmful_count + 1) >= 3 THEN 1
					ELSE archived
				END,
				last_used_at = ?,
				updated_at = ?
			WHERE id = ?
		`, now, now, id); err != nil {
			return fmt.Errorf("failed to record harmful outcome for %s: %w", id, err)
		}
	}

	return tx.Commit()
}

// Get retrieves a single memory record by ID, or nil if not found.
func (s *Store) Get(id string) (*Record, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	row := s.db.QueryRow(`
		SELECT id, scope, workspace, kind, title, content, tags_json, confidence,
			use_count, helpful_count, harmful_count, source_session,
			created_at, updated_at, last_used_at, archived
		FROM memories
		WHERE id = ?
	`, id)
	rec, err := scanRecord(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get memory %s: %w", id, err)
	}
	return rec, nil
}

// Archive marks a memory record as archived.
func (s *Store) Archive(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("memory id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`UPDATE memories SET archived = 1, updated_at = ? WHERE id = ?`, time.Now().UTC(), id); err != nil {
		return fmt.Errorf("failed to archive memory %s: %w", id, err)
	}
	return nil
}

// Delete permanently removes a memory record.
func (s *Store) Delete(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("memory id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`DELETE FROM memories WHERE id = ?`, id); err != nil {
		return fmt.Errorf("failed to delete memory %s: %w", id, err)
	}
	return nil
}

// List returns memories filtered by workspace, scope, and archive state.
func (s *Store) List(workspace string, scope string, includeArchived bool, limit int) ([]Record, error) {
	workspace = NormalizeWorkspace(workspace)
	scope = strings.ToLower(strings.TrimSpace(scope))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	var where []string
	var args []any
	if !includeArchived {
		where = append(where, "archived = 0")
	}

	switch scope {
	case "", "all":
		if workspace != "" {
			where = append(where, "(scope = ? OR (scope = ? AND workspace = ?))")
			args = append(args, ScopeGlobal, ScopeWorkspace, workspace)
		}
	case ScopeWorkspace:
		where = append(where, "scope = ?")
		args = append(args, ScopeWorkspace)
		if workspace != "" {
			where = append(where, "workspace = ?")
			args = append(args, workspace)
		}
	case ScopeGlobal:
		where = append(where, "scope = ?")
		args = append(args, ScopeGlobal)
	default:
		return nil, fmt.Errorf("invalid list scope %q", scope)
	}

	querySQL := `
		SELECT id, scope, workspace, kind, title, content, tags_json, confidence,
			use_count, helpful_count, harmful_count, source_session,
			created_at, updated_at, last_used_at, archived
		FROM memories`
	if len(where) > 0 {
		querySQL += " WHERE " + strings.Join(where, " AND ")
	}
	querySQL += " ORDER BY updated_at DESC LIMIT ?"
	args = append(args, limit)

	s.mu.RLock()
	rows, err := s.db.Query(querySQL, args...)
	if err != nil {
		s.mu.RUnlock()
		return nil, fmt.Errorf("failed to list memories: %w", err)
	}
	records, err := scanRecords(rows)
	rows.Close()
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	return records, nil
}

// Prune archives low-confidence or stale unused active memories.
func (s *Store) Prune(maxAgeDays int, minConf float64) (int, error) {
	if maxAgeDays < 0 {
		maxAgeDays = 0
	}
	if minConf <= 0 {
		minConf = 0.35
	}
	now := time.Now().UTC()
	cutoff := now.AddDate(0, 0, -maxAgeDays)

	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`
		UPDATE memories
		SET archived = 1, updated_at = ?
		WHERE archived = 0
			AND (confidence < 0.20 OR (updated_at < ? AND use_count = 0 AND confidence < ?))
	`, now, cutoff, minConf)
	if err != nil {
		return 0, fmt.Errorf("failed to prune memories: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("failed to inspect pruned row count: %w", err)
	}
	return int(n), nil
}

// Stats returns aggregate statistics across the memory store, with WorkspaceActive
// scoped to workspace when non-empty.
func (s *Store) Stats(workspace string) (Stats, error) {
	workspace = NormalizeWorkspace(workspace)
	st := Stats{ByKind: make(map[string]int)}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`
		SELECT scope, workspace, kind, use_count, helpful_count, harmful_count, archived
		FROM memories
	`)
	if err != nil {
		return st, fmt.Errorf("failed to query memory stats: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var scope, ws, kind string
		var uses, helpful, harmful, archived int
		if err := rows.Scan(&scope, &ws, &kind, &uses, &helpful, &harmful, &archived); err != nil {
			return st, fmt.Errorf("failed to scan memory stats: %w", err)
		}
		st.Total++
		st.TotalUses += uses
		st.TotalHelpful += helpful
		st.TotalHarmful += harmful
		if archived != 0 {
			st.Archived++
			continue
		}
		st.Active++
		st.ByKind[kind]++
		if scope == ScopeGlobal {
			st.GlobalActive++
		} else if scope == ScopeWorkspace && (workspace == "" || ws == workspace) {
			st.WorkspaceActive++
		}
	}
	if err := rows.Err(); err != nil {
		return st, fmt.Errorf("failed to iterate memory stats: %w", err)
	}
	return st, nil
}

// FormatPromptBlock renders recalled memories into compact, sanitized,
// byte-bounded lines suitable for system prompt injection.
func FormatPromptBlock(records []Record, maxBytes int) string {
	if len(records) == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = DefaultPromptBytes
	}

	var b strings.Builder
	for _, r := range records {
		line := fmt.Sprintf(
			"- [%s|%s|conf=%.2f] %s: %s",
			sanitizePromptField(r.ID),
			sanitizePromptField(r.Kind),
			r.Confidence,
			sanitizePromptField(r.Title),
			sanitizePromptField(r.Content),
		)
		if b.Len() == 0 {
			if len(line) > maxBytes {
				return truncateUTF8(line, maxBytes)
			}
			b.WriteString(line)
			continue
		}
		if b.Len()+1+len(line) > maxBytes {
			break
		}
		b.WriteByte('\n')
		b.WriteString(line)
	}
	return b.String()
}

func sanitizePromptField(s string) string {
	s = safetext.Sanitize(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.Join(strings.Fields(s), " ")
}

func tokenize(s string) []string {
	var out []string
	seen := make(map[string]bool)
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 2 {
			tok := cur.String()
			if !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
		}
		cur.Reset()
	}
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func tokenSet(s string) map[string]bool {
	toks := tokenize(s)
	if len(toks) == 0 {
		return nil
	}
	set := make(map[string]bool, len(toks))
	for _, tok := range toks {
		set[tok] = true
	}
	return set
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(rs rowScanner) (*Record, error) {
	var rec Record
	var tagsJSON string
	var lastUsed sql.NullTime
	var archived int
	err := rs.Scan(
		&rec.ID,
		&rec.Scope,
		&rec.Workspace,
		&rec.Kind,
		&rec.Title,
		&rec.Content,
		&tagsJSON,
		&rec.Confidence,
		&rec.UseCount,
		&rec.HelpfulCount,
		&rec.HarmfulCount,
		&rec.SourceSession,
		&rec.CreatedAt,
		&rec.UpdatedAt,
		&lastUsed,
		&archived,
	)
	if err != nil {
		return nil, err
	}
	rec.Tags = decodeTags(tagsJSON)
	if lastUsed.Valid {
		t := lastUsed.Time.UTC()
		rec.LastUsedAt = &t
	}
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	rec.Archived = archived != 0
	return &rec, nil
}

func scanRecords(rows *sql.Rows) ([]Record, error) {
	var records []Record
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan memory row: %w", err)
		}
		records = append(records, *rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate memory rows: %w", err)
	}
	return records, nil
}

func getRecordTx(tx *sql.Tx, id string) (*Record, error) {
	row := tx.QueryRow(`
		SELECT id, scope, workspace, kind, title, content, tags_json, confidence,
			use_count, helpful_count, harmful_count, source_session,
			created_at, updated_at, last_used_at, archived
		FROM memories
		WHERE id = ?
	`, id)
	rec, err := scanRecord(row)
	if err != nil {
		return nil, fmt.Errorf("failed to read back memory %s: %w", id, err)
	}
	return rec, nil
}
