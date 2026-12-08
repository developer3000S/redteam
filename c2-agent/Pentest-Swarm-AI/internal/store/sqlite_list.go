package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// ListCampaigns returns campaign summaries most-recent-first. The finding count
// is taken from each campaign's stored report (0 when none is stored). A limit
// <= 0 returns all rows.
func (s *sqliteStore) ListCampaigns(ctx context.Context, limit int) ([]CampaignSummary, error) {
	// LIMIT -1 means "no limit" in SQLite.
	lim := -1
	if limit > 0 {
		lim = limit
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT c.id, c.name, c.target, c.status, c.created_at,
       COALESCE(r.finding_count, 0)
FROM campaigns c
LEFT JOIN reports r ON r.campaign_id = c.id
ORDER BY c.created_at DESC, c.id DESC
LIMIT ?`, lim)
	if err != nil {
		return nil, fmt.Errorf("store: list campaigns: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []CampaignSummary
	for rows.Next() {
		var (
			idStr     string
			cs        CampaignSummary
			createdAt int64
		)
		if err := rows.Scan(&idStr, &cs.Name, &cs.Target, &cs.Status, &createdAt, &cs.FindingCount); err != nil {
			return nil, fmt.Errorf("store: scan campaign: %w", err)
		}
		id, err := uuid.Parse(idStr)
		if err != nil {
			return nil, fmt.Errorf("store: bad campaign id %q: %w", idStr, err)
		}
		cs.ID = id
		cs.CreatedAt = unixToTime(createdAt)
		out = append(out, cs)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list campaigns: %w", err)
	}
	return out, nil
}

// unixToTime converts a stored UnixNano column back to a UTC time.Time, treating
// 0 as the zero time.
func unixToTime(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}
