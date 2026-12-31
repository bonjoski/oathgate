package ledger

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	snapIDRe = regexp.MustCompile(`^og-[0-9]{8}-[0-9a-f]{8}$`)

	ErrInvalidSnapID  = errors.New("invalid snapshot ID (must match ^og-YYYYMMDD-<8-hex>$)")
	ErrSnapNotFound   = errors.New("snapshot not found")
	ErrSymlinkRefused = errors.New("oathgate security violation: symlink refused fail-closed")
	ErrUnsafeLedger   = errors.New("oathgate security violation: unsafe ledger file ownership or permissions")
	ErrCorruptLedger  = errors.New("oathgate ledger integrity check failed")
)

// HealthReport describes the read-only health of an existing SQLite ledger database.
type HealthReport struct {
	JournalMode         string
	SnapshotTableExists bool
	HasContentDigestCol bool
	SchemaVersion       string
	FileMode            os.FileMode
}

// VerifyFilesSafe Lstat-verifies dbPath and its SQLite WAL sidecars (-wal, -shm),
// failing closed on symlinks, non-regular files, foreign non-root UIDs, or 0o022 write bits.
func VerifyFilesSafe(dbPath string) error {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return err
	}
	for _, candidate := range []string{absPath, absPath + "-wal", absPath + "-shm"} {
		fi, lerr := os.Lstat(candidate)
		if os.IsNotExist(lerr) {
			continue
		}
		if lerr != nil {
			return fmt.Errorf("%w: lstat %q: %w", ErrUnsafeLedger, candidate, lerr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: ledger file %q", ErrSymlinkRefused, candidate)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %q is not a regular file", ErrUnsafeLedger, candidate)
		}
		if uerr := verifyFileOwnershipAndModeUnix(candidate, fi); uerr != nil {
			return uerr
		}
	}
	return nil
}

// InspectReadOnly validates dbPath (and any -wal/-shm sidecars) without mutating disk,
// creating directories/files, chmodding permissions, or running schema migrations.
func InspectReadOnly(ctx context.Context, dbPath string) (*HealthReport, error) {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	if verr := VerifyFilesSafe(absPath); verr != nil {
		return nil, verr
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, err
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("%w: %q is empty (0 bytes)", ErrCorruptLedger, absPath)
	}

	u := &url.URL{Scheme: "file", Path: filepath.ToSlash(absPath)}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Add("_pragma", "query_only(ON)")
	q.Add("_pragma", "busy_timeout(5000)")
	// When no -wal sidecar exists, immutable=1 guarantees SQLite will not create -shm/-wal files.
	if _, walErr := os.Lstat(absPath + "-wal"); os.IsNotExist(walErr) {
		q.Set("immutable", "1")
	}
	u.RawQuery = q.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("%w: open read-only: %w", ErrCorruptLedger, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	var checkRes string
	if qerr := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&checkRes); qerr != nil {
		return nil, fmt.Errorf("%w: PRAGMA quick_check: %w", ErrCorruptLedger, qerr)
	}
	if !strings.EqualFold(strings.TrimSpace(checkRes), "ok") {
		return nil, fmt.Errorf("%w: PRAGMA quick_check returned %q", ErrCorruptLedger, checkRes)
	}

	var journalMode string
	if jerr := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); jerr != nil {
		return nil, fmt.Errorf("%w: PRAGMA journal_mode: %w", ErrCorruptLedger, jerr)
	}

	var tableCount int
	if serr := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='snapshots'`).Scan(&tableCount); serr != nil {
		return nil, fmt.Errorf("%w: schema check: %w", ErrCorruptLedger, serr)
	}
	if tableCount == 0 {
		return nil, fmt.Errorf("%w: missing required snapshots table in %q", ErrCorruptLedger, absPath)
	}

	hasDigestCol, err := tableHasColumn(ctx, db, "snapshots", "content_digest")
	if err != nil {
		return nil, fmt.Errorf("%w: column check: %w", ErrCorruptLedger, err)
	}
	schemaVer := "v0.2.0"
	if hasDigestCol {
		schemaVer = "v0.2.2"
	}

	return &HealthReport{
		JournalMode:         strings.ToLower(strings.TrimSpace(journalMode)),
		SnapshotTableExists: true,
		HasContentDigestCol: hasDigestCol,
		SchemaVersion:       schemaVer,
		FileMode:            fi.Mode().Perm(),
	}, nil
}

// Snapshot represents an immutable local workspace checkpoint in the SQLite WAL DAG.
type Snapshot struct {
	ID            string    `json:"id"`
	ParentID      string    `json:"parent_id,omitempty"`
	RepoHash      string    `json:"repo_hash"`
	RepoRoot      string    `json:"repo_root"`
	WorktreeID    string    `json:"worktree_id"`
	Label         string    `json:"label,omitempty"`
	Trigger       string    `json:"trigger"` // "manual" | "fabrial_hook" | "pre_rewind"
	GitHead       string    `json:"git_head,omitempty"`
	GitBranch     string    `json:"git_branch,omitempty"`
	CoWBackend    string    `json:"cow_backend"`
	DurationMs    int64     `json:"duration_ms"`
	EntriesCloned int       `json:"entries_cloned"`
	BytesLogical  int64     `json:"bytes_logical"`
	Pinned        bool      `json:"pinned"`
	TinmindID     string    `json:"tinmind_trace_id,omitempty"`
	TinmindSeq    uint64    `json:"tinmind_seq,omitempty"`
	Fingerprint   string    `json:"fingerprint,omitempty"`
	ContentDigest string    `json:"content_digest,omitempty"`
	StoreRel      string    `json:"store_rel"`
	CreatedAt     time.Time `json:"created_at"`
}

// NewSnapID generates a cryptographically random snapshot ID (og-YYYYMMDD-<8-hex>).
func NewSnapID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("og-%s-%08x", time.Now().UTC().Format("20060102"), time.Now().UnixNano()&0xffffffff)
	}
	return fmt.Sprintf("og-%s-%s", time.Now().UTC().Format("20060102"), hex.EncodeToString(b[:]))
}

// ValidateSnapID enforces the strict ^og-[0-9]{8}-[0-9a-f]{8}$ grammar fail-closed.
func ValidateSnapID(id string) error {
	if !snapIDRe.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidSnapID, id)
	}
	return nil
}

// Store manages the local SQLite WAL checkpoint DAG.
type Store struct {
	db *sql.DB
}

// Open initializes (or opens) the SQLite WAL ledger at dbPath with strict non-symlink checks.
func Open(dbPath string) (*Store, error) {
	return OpenContext(context.Background(), dbPath)
}

// OpenContext initializes (or opens) the SQLite WAL ledger at dbPath using ctx for schema migration.
func OpenContext(ctx context.Context, dbPath string) (*Store, error) {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	if verr := VerifyFilesSafe(absPath); verr != nil {
		return nil, verr
	}
	if mkErr := os.MkdirAll(filepath.Dir(absPath), 0o700); mkErr != nil {
		return nil, mkErr
	}

	u := &url.URL{Scheme: "file", Path: filepath.ToSlash(absPath)}
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "foreign_keys(ON)")
	u.RawQuery = q.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite ledger: %w", err)
	}
	db.SetMaxOpenConns(1)

	if merr := migrate(ctx, db); merr != nil {
		_ = db.Close()
		return nil, merr
	}
	if cerr := chmodFileNoFollow(filepath.Dir(absPath), filepath.Base(absPath), 0o600); cerr != nil {
		_ = db.Close()
		return nil, cerr
	}
	return &Store{db: db}, nil
}

// Close closes the SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func migrate(ctx context.Context, db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS snapshots (
	id TEXT PRIMARY KEY,
	parent_id TEXT NOT NULL DEFAULT '',
	repo_hash TEXT NOT NULL,
	repo_root TEXT NOT NULL,
	worktree_id TEXT NOT NULL,
	label TEXT NOT NULL DEFAULT '',
	trigger TEXT NOT NULL,
	git_head TEXT NOT NULL DEFAULT '',
	git_branch TEXT NOT NULL DEFAULT '',
	cow_backend TEXT NOT NULL,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	entries_cloned INTEGER NOT NULL DEFAULT 0,
	bytes_logical INTEGER NOT NULL DEFAULT 0,
	pinned INTEGER NOT NULL DEFAULT 0,
	tinmind_trace_id TEXT NOT NULL DEFAULT '',
	tinmind_seq INTEGER NOT NULL DEFAULT 0,
	fingerprint TEXT NOT NULL DEFAULT '',
	content_digest TEXT NOT NULL DEFAULT '',
	store_rel TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_wt_created ON snapshots(worktree_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_created ON snapshots(created_at DESC);
`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	hasDigest, err := tableHasColumn(ctx, db, "snapshots", "content_digest")
	if err != nil {
		_, _ = db.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	if !hasDigest {
		if _, aerr := db.ExecContext(ctx, `ALTER TABLE snapshots ADD COLUMN content_digest TEXT NOT NULL DEFAULT ''`); aerr != nil && !strings.Contains(strings.ToLower(aerr.Error()), "duplicate column name") {
			_, _ = db.ExecContext(ctx, `ROLLBACK`)
			return aerr
		}
	}
	if _, cerr := db.ExecContext(ctx, `COMMIT`); cerr != nil {
		_, _ = db.ExecContext(ctx, `ROLLBACK`)
		return cerr
	}
	return migrateSHA512WorktreeIDs(ctx, db)
}

func tableHasColumn(ctx context.Context, db *sql.DB, table, col string) (bool, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull, pk int
		var dflt sql.NullString
		if serr := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); serr != nil {
			return false, serr
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

// migrateSHA512WorktreeIDs idempotently migrates legacy v0.1.0 worktree_id/repo_hash
// digests to CNSA 2.0 SHA-512 using the persisted repo_root column so existing snapshots
// remain queryable without retaining SHA-256 code.
func migrateSHA512WorktreeIDs(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT repo_root, worktree_id, repo_hash FROM snapshots WHERE repo_root != ''`)
	if err != nil {
		return err
	}
	type rowItem struct {
		repoRoot   string
		worktreeID string
		repoHash   string
	}
	var pending []rowItem
	for rows.Next() {
		var r rowItem
		if serr := rows.Scan(&r.repoRoot, &r.worktreeID, &r.repoHash); serr != nil {
			_ = rows.Close()
			return serr
		}
		wtSum := sha512.Sum512([]byte(r.repoRoot))
		wantWT := hex.EncodeToString(wtSum[:8])
		repoSum := sha512.Sum512([]byte(filepath.Base(r.repoRoot) + ":" + r.repoRoot))
		wantRH := hex.EncodeToString(repoSum[:8])
		if r.worktreeID != wantWT || r.repoHash != wantRH {
			pending = append(pending, rowItem{repoRoot: r.repoRoot, worktreeID: wantWT, repoHash: wantRH})
		}
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return rerr
	}
	_ = rows.Close()
	if len(pending) == 0 {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, p := range pending {
		if _, uerr := tx.ExecContext(ctx, `UPDATE snapshots SET worktree_id = ?, repo_hash = ? WHERE repo_root = ?`,
			p.worktreeID, p.repoHash, p.repoRoot); uerr != nil {
			return uerr
		}
	}
	return tx.Commit()
}

// Insert records a new immutable Snapshot node in the DAG.
func (s *Store) Insert(ctx context.Context, snap Snapshot) error {
	if err := ValidateSnapID(snap.ID); err != nil {
		return err
	}
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = time.Now().UTC()
	}
	pinnedInt := 0
	if snap.Pinned {
		pinnedInt = 1
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO snapshots (
	id, parent_id, repo_hash, repo_root, worktree_id, label, trigger,
	git_head, git_branch, cow_backend, duration_ms, entries_cloned, bytes_logical,
	pinned, tinmind_trace_id, tinmind_seq, fingerprint, content_digest, store_rel, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.ID, snap.ParentID, snap.RepoHash, snap.RepoRoot, snap.WorktreeID, snap.Label, snap.Trigger,
		snap.GitHead, snap.GitBranch, snap.CoWBackend, snap.DurationMs, snap.EntriesCloned, snap.BytesLogical,
		pinnedInt, snap.TinmindID, snap.TinmindSeq, snap.Fingerprint, snap.ContentDigest, snap.StoreRel, snap.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

// Get retrieves a snapshot by its validated ID.
func (s *Store) Get(ctx context.Context, snapID string) (*Snapshot, error) {
	if err := ValidateSnapID(snapID); err != nil {
		return nil, err
	}
	row := s.db.QueryRowContext(ctx, selectCols+` WHERE id = ?`, snapID)
	snap, err := scanSnap(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrSnapNotFound, snapID)
	}
	if err != nil {
		return nil, err
	}
	return &snap, nil
}

// LatestForWorktree returns the most recent snapshot for worktreeID, or (nil, nil) if none exist.
func (s *Store) LatestForWorktree(ctx context.Context, worktreeID string) (*Snapshot, error) {
	row := s.db.QueryRowContext(ctx, selectCols+` WHERE worktree_id = ? ORDER BY created_at DESC LIMIT 1`, worktreeID)
	snap, err := scanSnap(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &snap, nil
}

// ListForWorktree lists snapshots for a specific worktree newest-first.
func (s *Store) ListForWorktree(ctx context.Context, worktreeID string, limit int) ([]Snapshot, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, selectCols+` WHERE worktree_id = ? ORDER BY created_at DESC LIMIT ?`, worktreeID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanSnaps(rows)
}

// ListAll returns all snapshots newest-first (for GC & diagnostics).
func (s *Store) ListAll(ctx context.Context) ([]Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, selectCols+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanSnaps(rows)
}

// SetPinned toggles GC exemption on a snapshot.
func (s *Store) SetPinned(ctx context.Context, snapID string, pinned bool) error {
	if err := ValidateSnapID(snapID); err != nil {
		return err
	}
	val := 0
	if pinned {
		val = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE snapshots SET pinned = ? WHERE id = ?`, val, snapID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("%w: %s", ErrSnapNotFound, snapID)
	}
	return nil
}

// Delete removes a snapshot record from the DAG.
func (s *Store) Delete(ctx context.Context, snapID string) error {
	if err := ValidateSnapID(snapID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM snapshots WHERE id = ?`, snapID)
	return err
}

const selectCols = `SELECT
	id, parent_id, repo_hash, repo_root, worktree_id, label, trigger,
	git_head, git_branch, cow_backend, duration_ms, entries_cloned, bytes_logical,
	pinned, tinmind_trace_id, tinmind_seq, fingerprint, content_digest, store_rel, created_at
FROM snapshots`

type scanner interface {
	Scan(dest ...any) error
}

func scanSnap(sc scanner) (Snapshot, error) {
	var snap Snapshot
	var pinnedInt int
	var createdStr string
	err := sc.Scan(
		&snap.ID, &snap.ParentID, &snap.RepoHash, &snap.RepoRoot, &snap.WorktreeID,
		&snap.Label, &snap.Trigger, &snap.GitHead, &snap.GitBranch, &snap.CoWBackend,
		&snap.DurationMs, &snap.EntriesCloned, &snap.BytesLogical, &pinnedInt,
		&snap.TinmindID, &snap.TinmindSeq, &snap.Fingerprint, &snap.ContentDigest, &snap.StoreRel, &createdStr,
	)
	if err != nil {
		return Snapshot{}, err
	}
	snap.Pinned = pinnedInt != 0
	if ts, perr := time.Parse(time.RFC3339Nano, strings.TrimSpace(createdStr)); perr == nil {
		snap.CreatedAt = ts.UTC()
	}
	return snap, nil
}

func scanSnaps(rows *sql.Rows) ([]Snapshot, error) {
	var out []Snapshot
	for rows.Next() {
		snap, err := scanSnap(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}
