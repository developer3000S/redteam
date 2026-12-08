package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestCountCampaigns(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	if n, err := s.CountCampaigns(ctx); err != nil || n != 0 {
		t.Fatalf("empty count = %d, %v; want 0, nil", n, err)
	}
	for i := 0; i < 3; i++ {
		if err := s.SaveCampaign(ctx, pipeline.Campaign{ID: uuid.New()}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.CountCampaigns(ctx); err != nil || n != 3 {
		t.Fatalf("count = %d, %v; want 3, nil", n, err)
	}
}

func TestDeleteCampaignCascades(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	cid := uuid.New()

	if err := s.SaveCampaign(ctx, pipeline.Campaign{ID: cid, Name: "run"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(ctx, cid, &pipeline.PentestReport{Findings: []pipeline.ReportFinding{{Title: "x"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertFindings(ctx, cid, []pipeline.ReportFinding{weaknessFinding("CWE-89", "https://x/a", "SQLi")}); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteCampaign(ctx, cid); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// Campaign, report, and weaknesses must all be gone.
	if _, err := s.GetCampaign(ctx, cid); !errors.Is(err, ErrNotFound) {
		t.Errorf("campaign should be gone, got %v", err)
	}
	if _, err := s.GetReport(ctx, cid); !errors.Is(err, ErrNotFound) {
		t.Errorf("report should be gone, got %v", err)
	}
	ws, err := s.ListWeaknesses(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 0 {
		t.Errorf("weaknesses should be gone, got %d", len(ws))
	}
	if n, _ := s.CountCampaigns(ctx); n != 0 {
		t.Errorf("count after delete = %d want 0", n)
	}
}

func TestDeleteCampaignNotFound(t *testing.T) {
	if err := openTestStore(t).DeleteCampaign(context.Background(), uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting unknown campaign should return ErrNotFound, got %v", err)
	}
}
