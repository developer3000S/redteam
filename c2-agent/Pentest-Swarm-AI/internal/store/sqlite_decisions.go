package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decisionlog"
)

// SaveDecisions appends a campaign's decision-log entries in one transaction.
// Each decision's campaign_id is set to campaignID (so a caller need not
// pre-populate it), and a decision with a nil ID is assigned a fresh one.
func (s *sqliteStore) SaveDecisions(ctx context.Context, campaignID uuid.UUID, decisions []decisionlog.Decision) error {
	if len(decisions) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin save decisions: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit

	cid := campaignID.String()
	for _, d := range decisions {
		id := d.ID
		if id == uuid.Nil {
			id = uuid.New()
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO decisions (id, campaign_id, time, agent, hypothesis, action, why, result, tokens_used)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	campaign_id=excluded.campaign_id, time=excluded.time, agent=excluded.agent,
	hypothesis=excluded.hypothesis, action=excluded.action, why=excluded.why,
	result=excluded.result, tokens_used=excluded.tokens_used`,
			id.String(), cid, d.Time.UTC().UnixNano(), d.Agent, d.Hypothesis, d.Action, d.Why, d.Result, d.TokensUsed); err != nil {
			return fmt.Errorf("store: insert decision: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit save decisions: %w", err)
	}
	return nil
}

// ListDecisions returns a campaign's persisted decisions most-recent-first. A
// limit <= 0 returns all.
func (s *sqliteStore) ListDecisions(ctx context.Context, campaignID uuid.UUID, limit int) ([]decisionlog.Decision, error) {
	lim := -1
	if limit > 0 {
		lim = limit
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, time, agent, hypothesis, action, why, result, tokens_used
FROM decisions WHERE campaign_id = ?
ORDER BY time DESC, id DESC
LIMIT ?`, campaignID.String(), lim)
	if err != nil {
		return nil, fmt.Errorf("store: list decisions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []decisionlog.Decision
	for rows.Next() {
		var (
			d     decisionlog.Decision
			idStr string
			t     int64
		)
		if err := rows.Scan(&idStr, &t, &d.Agent, &d.Hypothesis, &d.Action, &d.Why, &d.Result, &d.TokensUsed); err != nil {
			return nil, fmt.Errorf("store: scan decision: %w", err)
		}
		id, err := uuid.Parse(idStr)
		if err != nil {
			return nil, fmt.Errorf("store: bad decision id %q: %w", idStr, err)
		}
		d.ID = id
		d.CampaignID = campaignID
		d.Time = unixToTime(t)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list decisions: %w", err)
	}
	return out, nil
}
