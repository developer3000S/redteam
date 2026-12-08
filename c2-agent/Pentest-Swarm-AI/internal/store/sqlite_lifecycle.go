package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// UpsertFindings records each finding under its pipeline Fingerprint for the
// campaign. A fingerprint already present is updated in place (last_seen bumped,
// seen_count incremented, status re-opened, title/severity/data refreshed to the
// latest instance) rather than duplicated — the weakness lifecycle at the heart
// of open->closed tracking. Returns the number of rows newly inserted. The whole
// batch runs in one transaction.
func (s *sqliteStore) UpsertFindings(ctx context.Context, campaignID uuid.UUID, findings []pipeline.ReportFinding) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin upsert: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit

	cid := campaignID.String()
	now := s.now().UTC().UnixNano()
	inserted := 0

	for _, f := range findings {
		fp := f.Fingerprint()
		data, err := json.Marshal(f)
		if err != nil {
			return 0, fmt.Errorf("store: marshal finding: %w", err)
		}

		var exists int
		err = tx.QueryRowContext(ctx,
			`SELECT 1 FROM weaknesses WHERE campaign_id = ? AND fingerprint = ?`, cid, fp).Scan(&exists)
		switch {
		case err == sql.ErrNoRows:
			if _, err := tx.ExecContext(ctx, `
INSERT INTO weaknesses (campaign_id, fingerprint, title, severity, status, first_seen, last_seen, seen_count, data)
VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`,
				cid, fp, f.Title, string(f.Severity.Normalize()), StatusOpen, now, now, data); err != nil {
				return 0, fmt.Errorf("store: insert weakness: %w", err)
			}
			inserted++
		case err != nil:
			return 0, fmt.Errorf("store: probe weakness: %w", err)
		default:
			if _, err := tx.ExecContext(ctx, `
UPDATE weaknesses
SET title = ?, severity = ?, status = ?, last_seen = ?, seen_count = seen_count + 1, data = ?
WHERE campaign_id = ? AND fingerprint = ?`,
				f.Title, string(f.Severity.Normalize()), StatusOpen, now, data, cid, fp); err != nil {
				return 0, fmt.Errorf("store: update weakness: %w", err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit upsert: %w", err)
	}
	return inserted, nil
}

// ListWeaknesses returns the tracked weaknesses for a campaign, most-recently-
// seen first.
func (s *sqliteStore) ListWeaknesses(ctx context.Context, campaignID uuid.UUID) ([]Weakness, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT fingerprint, title, severity, status, first_seen, last_seen, seen_count
FROM weaknesses WHERE campaign_id = ?
ORDER BY last_seen DESC, fingerprint ASC`, campaignID.String())
	if err != nil {
		return nil, fmt.Errorf("store: list weaknesses: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Weakness
	for rows.Next() {
		var (
			w                   Weakness
			firstSeen, lastSeen int64
		)
		if err := rows.Scan(&w.Fingerprint, &w.Title, &w.Severity, &w.Status, &firstSeen, &lastSeen, &w.SeenCount); err != nil {
			return nil, fmt.Errorf("store: scan weakness: %w", err)
		}
		w.CampaignID = campaignID
		w.FirstSeen = unixToTime(firstSeen)
		w.LastSeen = unixToTime(lastSeen)
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list weaknesses: %w", err)
	}
	return out, nil
}

// SetWeaknessStatus updates one weakness's status (e.g. StatusClosed for a fixed
// weakness). Returns ErrNotFound when the weakness is unknown.
func (s *sqliteStore) SetWeaknessStatus(ctx context.Context, campaignID uuid.UUID, fingerprint, status string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE weaknesses SET status = ? WHERE campaign_id = ? AND fingerprint = ?`,
		status, campaignID.String(), fingerprint)
	if err != nil {
		return fmt.Errorf("store: set weakness status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: set weakness status: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
