package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestListCampaignsMostRecentFirst(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	base := time.Now().UTC().Truncate(time.Second)
	// Insert out of chronological order to prove ORDER BY works.
	older := pipeline.Campaign{ID: uuid.New(), Name: "old", Target: "a.example.com", CreatedAt: base.Add(-2 * time.Hour)}
	newer := pipeline.Campaign{ID: uuid.New(), Name: "new", Target: "b.example.com", CreatedAt: base}
	mid := pipeline.Campaign{ID: uuid.New(), Name: "mid", Target: "c.example.com", CreatedAt: base.Add(-1 * time.Hour)}
	for _, c := range []pipeline.Campaign{older, newer, mid} {
		if err := s.SaveCampaign(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	// Give the newest campaign a report with 3 findings.
	if err := s.SaveReport(ctx, newer.ID, &pipeline.PentestReport{Findings: []pipeline.ReportFinding{{}, {}, {}}}); err != nil {
		t.Fatal(err)
	}

	list, err := s.ListCampaigns(ctx, 0) // no limit
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("got %d campaigns want 3", len(list))
	}
	if list[0].Name != "new" || list[1].Name != "mid" || list[2].Name != "old" {
		t.Errorf("wrong order: %s, %s, %s", list[0].Name, list[1].Name, list[2].Name)
	}
	// Finding count comes from the stored report.
	if list[0].FindingCount != 3 {
		t.Errorf("newest finding count = %d want 3", list[0].FindingCount)
	}
	if list[1].FindingCount != 0 {
		t.Errorf("campaign without report should have 0 findings, got %d", list[1].FindingCount)
	}
	// CreatedAt round-trips.
	if !list[0].CreatedAt.Equal(base) {
		t.Errorf("created_at mismatch: got %v want %v", list[0].CreatedAt, base)
	}
	// ID round-trips.
	if list[0].ID != newer.ID {
		t.Errorf("id mismatch: got %s want %s", list[0].ID, newer.ID)
	}
}

func TestListCampaignsLimit(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	base := time.Now().UTC()
	for i := 0; i < 5; i++ {
		c := pipeline.Campaign{ID: uuid.New(), Name: "c", CreatedAt: base.Add(time.Duration(i) * time.Minute)}
		if err := s.SaveCampaign(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListCampaigns(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Errorf("limit not applied: got %d want 2", len(list))
	}
}

func TestListCampaignsEmpty(t *testing.T) {
	list, err := openTestStore(t).ListCampaigns(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Errorf("empty store should list nothing, got %d", len(list))
	}
}
