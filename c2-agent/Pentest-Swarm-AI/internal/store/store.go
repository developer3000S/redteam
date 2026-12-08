// Package store is a self-contained persistence layer for campaigns, their
// reports, and the weakness lifecycle (open -> closed) across re-runs. It is
// deliberately decoupled from the swarm engine: it depends only on the pure
// pipeline types and a pure-Go SQLite driver, so it can be built and tested in
// isolation and wired into a run path later (UI-1.3/UI-1.4).
package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decisionlog"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// ErrNotFound is returned when a requested campaign or report does not exist.
var ErrNotFound = errors.New("store: not found")

// CampaignSummary is the lightweight row used for history/listing views: enough
// to render a campaigns list without loading full reports. FindingCount is the
// finding count of the campaign's stored report (0 when no report is stored).
type CampaignSummary struct {
	ID           uuid.UUID `json:"id"`
	Name         string    `json:"name"`
	Target       string    `json:"target"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	FindingCount int       `json:"finding_count"`
}

// CampaignStore persists campaigns and their reports. Implementations must be
// safe for sequential use; a SQLite-backed implementation is provided by Open.
type CampaignStore interface {
	// SaveCampaign inserts or updates a campaign by its ID.
	SaveCampaign(ctx context.Context, c pipeline.Campaign) error
	// GetCampaign returns a campaign by ID, or ErrNotFound.
	GetCampaign(ctx context.Context, id uuid.UUID) (pipeline.Campaign, error)
	// ListCampaigns returns campaign summaries most-recent-first (by created_at).
	// A limit <= 0 means "no limit".
	ListCampaigns(ctx context.Context, limit int) ([]CampaignSummary, error)

	// SaveReport inserts or replaces the stored report for a campaign.
	SaveReport(ctx context.Context, campaignID uuid.UUID, rep *pipeline.PentestReport) error
	// GetReport returns the stored report for a campaign, or ErrNotFound.
	GetReport(ctx context.Context, campaignID uuid.UUID) (*pipeline.PentestReport, error)

	// UpsertFindings records each finding under its pipeline Fingerprint for a
	// campaign: a re-seen weakness updates its last_seen (and is re-opened)
	// rather than duplicating. Returns how many rows were newly inserted.
	UpsertFindings(ctx context.Context, campaignID uuid.UUID, findings []pipeline.ReportFinding) (inserted int, err error)
	// ListWeaknesses returns the tracked weaknesses for a campaign,
	// most-recently-seen first.
	ListWeaknesses(ctx context.Context, campaignID uuid.UUID) ([]Weakness, error)
	// SetWeaknessStatus updates the status of one weakness (by campaign +
	// fingerprint), e.g. marking a fixed weakness StatusClosed. Returns
	// ErrNotFound when the weakness is unknown.
	SetWeaknessStatus(ctx context.Context, campaignID uuid.UUID, fingerprint, status string) error

	// SaveDecisions appends the agents' decision-log entries for a campaign. A
	// decision with a nil ID is assigned a fresh one.
	SaveDecisions(ctx context.Context, campaignID uuid.UUID, decisions []decisionlog.Decision) error
	// ListDecisions returns a campaign's persisted decisions most-recent-first. A
	// limit <= 0 means "no limit".
	ListDecisions(ctx context.Context, campaignID uuid.UUID, limit int) ([]decisionlog.Decision, error)

	// CountCampaigns returns the number of stored campaigns.
	CountCampaigns(ctx context.Context) (int, error)
	// DeleteCampaign removes a campaign and all of its associated data (report
	// and tracked weaknesses). Returns ErrNotFound when the campaign is unknown.
	DeleteCampaign(ctx context.Context, id uuid.UUID) error

	// Close releases the underlying database handle.
	Close() error
}

// Weakness lifecycle statuses.
const (
	StatusOpen   = "open"
	StatusClosed = "closed"
)

// Weakness is one tracked weakness in a campaign, keyed by fingerprint. It
// carries the lifecycle timestamps/status plus a light summary of the most
// recent instance.
type Weakness struct {
	CampaignID  uuid.UUID `json:"campaign_id"`
	Fingerprint string    `json:"fingerprint"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	SeenCount   int       `json:"seen_count"`
}
