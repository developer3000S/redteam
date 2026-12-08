package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// CountCampaigns returns the number of stored campaigns.
func (s *sqliteStore) CountCampaigns(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM campaigns`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count campaigns: %w", err)
	}
	return n, nil
}

// DeleteCampaign removes a campaign and all of its associated data (its report
// and tracked weaknesses) in one transaction. Returns ErrNotFound when the
// campaign row did not exist.
func (s *sqliteStore) DeleteCampaign(ctx context.Context, id uuid.UUID) error {
	cid := id.String()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit

	if _, err := tx.ExecContext(ctx, `DELETE FROM reports WHERE campaign_id = ?`, cid); err != nil {
		return fmt.Errorf("store: delete report: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM weaknesses WHERE campaign_id = ?`, cid); err != nil {
		return fmt.Errorf("store: delete weaknesses: %w", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM campaigns WHERE id = ?`, cid)
	if err != nil {
		return fmt.Errorf("store: delete campaign: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete campaign: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete: %w", err)
	}
	return nil
}
