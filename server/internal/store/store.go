package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	MaxVersionsToKeep = 30
	MaxVaultBytes     = 16 * 1024 * 1024
)

var (
	ErrNotFound            = errors.New("not found")
	ErrPreconditionFailed  = errors.New("precondition failed")
	ErrKeyEpochConflict    = errors.New("key epoch conflict")
	ErrInvalidToken        = errors.New("invalid or revoked token")
	ErrDuplicateDeviceName = errors.New("device already exists")
)

type Store struct {
	db *sql.DB
}

type VaultRecord struct {
	Version   int64
	ETag      string
	KeyEpoch  uint64
	Blob      []byte
	Size      int64
	CreatedAt int64
	DeviceID  string
}

type VaultVersionMeta struct {
	Version   int64
	ETag      string
	KeyEpoch  uint64
	Size      int64
	CreatedAt int64
	DeviceID  string
}

type Device struct {
	ID         string
	Name       string
	CreatedAt  int64
	LastSeenAt *int64
	RevokedAt  *int64
}

type PutCondition struct {
	IfNoneMatchStar bool
	IfMatch         string
}

type PutConflictError struct {
	Err     error
	Current *VaultRecord
}

func (e *PutConflictError) Error() string {
	return e.Err.Error()
}

func (e *PutConflictError) Unwrap() error {
	return e.Err
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create db dir: %w", err)
			}
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = "file:" + dbPath + "?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Serialize SQLite access in-process so BEGIN IMMEDIATE transactions never contend.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

func (s *Store) initSchema() error {
	pragmas := []string{
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA busy_timeout = 5000;`,
	}
	for _, p := range pragmas {
		if _, err := s.db.Exec(p); err != nil {
			return fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	const schema = `
CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	created_at INTEGER NOT NULL,
	last_seen_at INTEGER,
	revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS vault_versions (
	version INTEGER PRIMARY KEY AUTOINCREMENT,
	etag TEXT NOT NULL UNIQUE,
	key_epoch INTEGER NOT NULL,
	blob BLOB NOT NULL,
	size INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	device_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	current_version INTEGER NOT NULL REFERENCES vault_versions(version)
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("init schema: %w", err)
	}
	return nil
}

func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func generateRandomID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func generateRawToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ps_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func computeETag(version int64, blob []byte) string {
	sum := sha256.Sum256(blob)
	return fmt.Sprintf(`"v%d-%s"`, version, hex.EncodeToString(sum[:8]))
}

func NormalizeETag(raw string) string {
	return strings.TrimSpace(raw)
}

func (s *Store) AddDevice(ctx context.Context, name string) (Device, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return Device{}, "", fmt.Errorf("invalid device name")
	}

	id, err := generateRandomID()
	if err != nil {
		return Device{}, "", err
	}
	token, err := generateRawToken()
	if err != nil {
		return Device{}, "", err
	}
	tokenHash := HashToken(token)
	now := time.Now().Unix()

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO devices (id, name, token_hash, created_at) VALUES (?, ?, ?, ?)`,
		id, name, tokenHash, now,
	)
	if err != nil {
		return Device{}, "", fmt.Errorf("insert device: %w", err)
	}

	return Device{
		ID:        id,
		Name:      name,
		CreatedAt: now,
	}, token, nil
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, created_at, last_seen_at, revoked_at FROM devices ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Device
	for rows.Next() {
		var d Device
		var lastSeen, revoked sql.NullInt64
		if err := rows.Scan(&d.ID, &d.Name, &d.CreatedAt, &lastSeen, &revoked); err != nil {
			return nil, err
		}
		if lastSeen.Valid {
			v := lastSeen.Int64
			d.LastSeenAt = &v
		}
		if revoked.Valid {
			v := revoked.Int64
			d.RevokedAt = &v
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) RevokeDevice(ctx context.Context, idOrName string) (int64, error) {
	idOrName = strings.TrimSpace(idOrName)
	if idOrName == "" {
		return 0, ErrNotFound
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`UPDATE devices SET revoked_at = ? WHERE (id = ? OR name = ?) AND revoked_at IS NULL`,
		now, idOrName, idOrName,
	)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrNotFound
	}
	return n, nil
}

func (s *Store) AuthenticateToken(ctx context.Context, rawToken string) (Device, error) {
	if len(rawToken) < 16 || len(rawToken) > 256 {
		return Device{}, ErrInvalidToken
	}
	wantHash := HashToken(rawToken)

	var d Device
	var storedHash string
	var lastSeen, revoked sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, token_hash, created_at, last_seen_at, revoked_at FROM devices WHERE token_hash = ?`,
		wantHash,
	).Scan(&d.ID, &d.Name, &storedHash, &d.CreatedAt, &lastSeen, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrInvalidToken
	}
	if err != nil {
		return Device{}, err
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(wantHash)) != 1 {
		return Device{}, ErrInvalidToken
	}
	if revoked.Valid {
		return Device{}, ErrInvalidToken
	}

	now := time.Now().Unix()
	if !lastSeen.Valid || now-lastSeen.Int64 >= 60 {
		_, _ = s.db.ExecContext(ctx, `UPDATE devices SET last_seen_at = ? WHERE id = ?`, now, d.ID)
	}
	return d, nil
}

func (s *Store) GetCurrentVault(ctx context.Context) (*VaultRecord, error) {
	var rec VaultRecord
	err := s.db.QueryRowContext(ctx, `
		SELECT v.version, v.etag, v.key_epoch, v.blob, v.size, v.created_at, v.device_id
		FROM vault_state s
		JOIN vault_versions v ON v.version = s.current_version
		WHERE s.id = 1
	`).Scan(&rec.Version, &rec.ETag, &rec.KeyEpoch, &rec.Blob, &rec.Size, &rec.CreatedAt, &rec.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) PutVault(
	ctx context.Context,
	deviceID string,
	keyEpoch uint64,
	blob []byte,
	cond PutCondition,
) (*VaultRecord, error) {
	if len(blob) == 0 || len(blob) > MaxVaultBytes {
		return nil, fmt.Errorf("invalid vault size: %d", len(blob))
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	current, err := getCurrentVaultTx(ctx, tx)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	if cond.IfNoneMatchStar {
		if current != nil {
			return nil, &PutConflictError{
				Err:     ErrPreconditionFailed,
				Current: current,
			}
		}
	} else {
		if current == nil {
			return nil, &PutConflictError{
				Err: ErrPreconditionFailed,
			}
		}
		// Reject stale master-password epochs even if ETag is also stale so clients
		// immediately prompt for the rotated password instead of looping on 412.
		if keyEpoch < current.KeyEpoch {
			return nil, &PutConflictError{
				Err:     ErrKeyEpochConflict,
				Current: current,
			}
		}
		if NormalizeETag(cond.IfMatch) != current.ETag {
			return nil, &PutConflictError{
				Err:     ErrPreconditionFailed,
				Current: current,
			}
		}
	}

	nextVersion, err := nextVersionTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	etag := computeETag(nextVersion, blob)
	now := time.Now().Unix()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO vault_versions (version, etag, key_epoch, blob, size, created_at, device_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, nextVersion, etag, keyEpoch, blob, len(blob), now, deviceID)
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO vault_state (id, current_version) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET current_version = excluded.current_version
	`, nextVersion)
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		DELETE FROM vault_versions
		WHERE version NOT IN (
			SELECT version FROM vault_versions ORDER BY version DESC LIMIT ?
		)
	`, MaxVersionsToKeep)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &VaultRecord{
		Version:   nextVersion,
		ETag:      etag,
		KeyEpoch:  keyEpoch,
		Size:      int64(len(blob)),
		CreatedAt: now,
		DeviceID:  deviceID,
	}, nil
}

func (s *Store) ListVaultVersions(ctx context.Context) ([]VaultVersionMeta, int64, error) {
	var currentVersion int64
	err := s.db.QueryRowContext(ctx, `SELECT current_version FROM vault_state WHERE id = 1`).Scan(&currentVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT version, etag, key_epoch, size, created_at, device_id
		FROM vault_versions
		ORDER BY version DESC
	`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []VaultVersionMeta
	for rows.Next() {
		var m VaultVersionMeta
		if err := rows.Scan(&m.Version, &m.ETag, &m.KeyEpoch, &m.Size, &m.CreatedAt, &m.DeviceID); err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	return out, currentVersion, rows.Err()
}

// RollbackToVersion creates a new head version containing the exact blob and key_epoch
// of `targetVersion`, generating a fresh ETag so clients pick up the rollback cleanly.
func (s *Store) RollbackToVersion(ctx context.Context, targetVersion int64) (*VaultRecord, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var keyEpoch uint64
	var blob []byte
	err = tx.QueryRowContext(ctx,
		`SELECT key_epoch, blob FROM vault_versions WHERE version = ?`,
		targetVersion,
	).Scan(&keyEpoch, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	nextVersion, err := nextVersionTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	etag := computeETag(nextVersion, blob)
	now := time.Now().Unix()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO vault_versions (version, etag, key_epoch, blob, size, created_at, device_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, nextVersion, etag, keyEpoch, blob, len(blob), now, fmt.Sprintf("rollback-from-v%d", targetVersion))
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO vault_state (id, current_version) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET current_version = excluded.current_version
	`, nextVersion)
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		DELETE FROM vault_versions
		WHERE version NOT IN (
			SELECT version FROM vault_versions ORDER BY version DESC LIMIT ?
		)
	`, MaxVersionsToKeep)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &VaultRecord{
		Version:   nextVersion,
		ETag:      etag,
		KeyEpoch:  keyEpoch,
		Size:      int64(len(blob)),
		CreatedAt: now,
		DeviceID:  fmt.Sprintf("rollback-from-v%d", targetVersion),
	}, nil
}

// Backup writes a consistent point-in-time SQLite snapshot using VACUUM INTO.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	destPath = filepath.Clean(destPath)
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	_ = os.Remove(destPath)

	// VACUUM INTO does not accept bound parameters in SQLite; escape single quotes strictly.
	escaped := strings.ReplaceAll(destPath, "'", "''")
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return fmt.Errorf("vacuum into backup: %w", err)
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return fmt.Errorf("chmod backup: %w", err)
	}
	return nil
}

func getCurrentVaultTx(ctx context.Context, tx *sql.Tx) (*VaultRecord, error) {
	var rec VaultRecord
	err := tx.QueryRowContext(ctx, `
		SELECT v.version, v.etag, v.key_epoch, v.blob, v.size, v.created_at, v.device_id
		FROM vault_state s
		JOIN vault_versions v ON v.version = s.current_version
		WHERE s.id = 1
	`).Scan(&rec.Version, &rec.ETag, &rec.KeyEpoch, &rec.Blob, &rec.Size, &rec.CreatedAt, &rec.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func nextVersionTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var maxVer sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM vault_versions`).Scan(&maxVer); err != nil {
		return 0, err
	}
	if !maxVer.Valid {
		return 1, nil
	}
	return maxVer.Int64 + 1, nil
}
