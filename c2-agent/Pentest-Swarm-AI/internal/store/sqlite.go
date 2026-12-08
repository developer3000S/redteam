package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)
)

// sqliteStore is the SQLite-backed CampaignStore. Campaigns and reports are
// stored as JSON blobs keyed by id, with a few promoted columns (target,
// created_at, finding_count) for cheap listing.
type sqliteStore struct {
	db *sql.DB
	// now returns the current time; overridable in tests for deterministic
	// lifecycle timestamps. Defaults to time.Now.
	now func() time.Time
}

// Open opens (creating if needed) a SQLite-backed store at path. Use ":memory:"
// for an ephemeral in-process database. Tables are created on open if absent, so
// opening an existing database is safe and non-destructive.
func Open(path string) (CampaignStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("store: empty database path")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("store: open %q: %w", path, err)
	}
	// An in-memory database lives only inside a single connection; cap the pool
	// so every query sees the same database.
	if isMemory(path) {
		db.SetMaxOpenConns(1)
	}
	s := &sqliteStore{db: db, now: time.Now}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func isMemory(path string) bool {
	return path == ":memory:" || strings.Contains(path, ":memory:") || strings.Contains(path, "mode=memory")
}

// migrate creates the schema if it does not already exist. It is idempotent.
func (s *sqliteStore) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS campaigns (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL DEFAULT '',
	target      TEXT NOT NULL DEFAULT '',
	status      TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL DEFAULT 0,
	data        BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
	campaign_id   TEXT PRIMARY KEY,
	report_id     TEXT NOT NULL DEFAULT '',
	target        TEXT NOT NULL DEFAULT '',
	generated_at  INTEGER NOT NULL DEFAULT 0,
	finding_count INTEGER NOT NULL DEFAULT 0,
	data          BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS weaknesses (
	campaign_id TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	title       TEXT NOT NULL DEFAULT '',
	severity    TEXT NOT NULL DEFAULT '',
	status      TEXT NOT NULL DEFAULT 'open',
	first_seen  INTEGER NOT NULL DEFAULT 0,
	last_seen   INTEGER NOT NULL DEFAULT 0,
	seen_count  INTEGER NOT NULL DEFAULT 0,
	data        BLOB NOT NULL,
	PRIMARY KEY (campaign_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS decisions (
	id          TEXT PRIMARY KEY,
	campaign_id TEXT NOT NULL DEFAULT '',
	time        INTEGER NOT NULL DEFAULT 0,
	agent       TEXT NOT NULL DEFAULT '',
	hypothesis  TEXT NOT NULL DEFAULT '',
	action      TEXT NOT NULL DEFAULT '',
	why         TEXT NOT NULL DEFAULT '',
	result      TEXT NOT NULL DEFAULT '',
	tokens_used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_decisions_campaign ON decisions (campaign_id, time DESC);`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}

func (s *sqliteStore) Close() error { return s.db.Close() }

func (s *sqliteStore) SaveCampaign(ctx context.Context, c pipeline.Campaign) error {
	data, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("store: marshal campaign: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO campaigns (id, name, target, status, created_at, data)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	name=excluded.name, target=excluded.target, status=excluded.status,
	created_at=excluded.created_at, data=excluded.data`,
		c.ID.String(), c.Name, c.Target, string(c.Status), c.CreatedAt.UTC().UnixNano(), data)
	if err != nil {
		return fmt.Errorf("store: save campaign: %w", err)
	}
	return nil
}

func (s *sqliteStore) GetCampaign(ctx context.Context, id uuid.UUID) (pipeline.Campaign, error) {
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT data FROM campaigns WHERE id = ?`, id.String()).Scan(&data)
	if err == sql.ErrNoRows {
		return pipeline.Campaign{}, ErrNotFound
	}
	if err != nil {
		return pipeline.Campaign{}, fmt.Errorf("store: get campaign: %w", err)
	}
	var c pipeline.Campaign
	if err := json.Unmarshal(data, &c); err != nil {
		return pipeline.Campaign{}, fmt.Errorf("store: unmarshal campaign: %w", err)
	}
	return c, nil
}

func (s *sqliteStore) SaveReport(ctx context.Context, campaignID uuid.UUID, rep *pipeline.PentestReport) error {
	if rep == nil {
		return fmt.Errorf("store: save report: nil report")
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return fmt.Errorf("store: marshal report: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO reports (campaign_id, report_id, target, generated_at, finding_count, data)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(campaign_id) DO UPDATE SET
	report_id=excluded.report_id, target=excluded.target,
	generated_at=excluded.generated_at, finding_count=excluded.finding_count,
	data=excluded.data`,
		campaignID.String(), rep.ID.String(), rep.Target, rep.GeneratedAt.UTC().UnixNano(), len(rep.Findings), data)
	if err != nil {
		return fmt.Errorf("store: save report: %w", err)
	}
	return nil
}

func (s *sqliteStore) GetReport(ctx context.Context, campaignID uuid.UUID) (*pipeline.PentestReport, error) {
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT data FROM reports WHERE campaign_id = ?`, campaignID.String()).Scan(&data)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get report: %w", err)
	}
	var rep pipeline.PentestReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("store: unmarshal report: %w", err)
	}
	return &rep, nil
}
