package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// openTestStore opens an in-memory store and registers cleanup.
func openTestStore(t *testing.T) CampaignStore {
	t.Helper()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSaveGetReportRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	campaignID := uuid.New()
	rep := &pipeline.PentestReport{
		ID:          uuid.New(),
		CampaignID:  campaignID,
		Target:      "acme.example.com",
		GeneratedAt: time.Now().UTC().Truncate(time.Second),
		Findings: []pipeline.ReportFinding{
			{ID: uuid.New(), Title: "SQL Injection", Severity: pipeline.SeverityCritical, CVSSScore: 9.8, CWE: "CWE-89",
				AffectedComponents: []string{"https://x/item?id="}},
			{ID: uuid.New(), Title: "Reflected XSS", Severity: pipeline.SeverityMedium, CWE: "CWE-79"},
		},
	}
	if err := s.SaveReport(ctx, campaignID, rep); err != nil {
		t.Fatalf("SaveReport: %v", err)
	}

	got, err := s.GetReport(ctx, campaignID)
	if err != nil {
		t.Fatalf("GetReport: %v", err)
	}
	if got.Target != rep.Target || got.ID != rep.ID {
		t.Errorf("report scalars not preserved: got target=%q id=%s", got.Target, got.ID)
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings not preserved: got %d want 2", len(got.Findings))
	}
	if got.Findings[0].Title != "SQL Injection" || got.Findings[0].CWE != "CWE-89" {
		t.Errorf("finding[0] mismatch: %+v", got.Findings[0])
	}
	if len(got.Findings[0].AffectedComponents) != 1 || got.Findings[0].AffectedComponents[0] != "https://x/item?id=" {
		t.Errorf("affected components not preserved: %+v", got.Findings[0].AffectedComponents)
	}
}

func TestSaveReportUpsertReplaces(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	cid := uuid.New()

	if err := s.SaveReport(ctx, cid, &pipeline.PentestReport{Target: "v1", Findings: []pipeline.ReportFinding{{Title: "a"}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(ctx, cid, &pipeline.PentestReport{Target: "v2", Findings: nil}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetReport(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if got.Target != "v2" || len(got.Findings) != 0 {
		t.Errorf("upsert should replace: got target=%q findings=%d", got.Target, len(got.Findings))
	}
}

func TestGetReportNotFound(t *testing.T) {
	s := openTestStore(t)
	_, err := s.GetReport(context.Background(), uuid.New())
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("missing report should return ErrNotFound, got %v", err)
	}
}

func TestSaveGetCampaign(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	c := pipeline.Campaign{ID: uuid.New(), Name: "run-1", Target: "acme.example.com", Status: pipeline.StatusComplete, CreatedAt: time.Now().UTC()}
	if err := s.SaveCampaign(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "run-1" || got.Target != "acme.example.com" || got.Status != pipeline.StatusComplete {
		t.Errorf("campaign not preserved: %+v", got)
	}
	if _, err := s.GetCampaign(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing campaign should return ErrNotFound, got %v", err)
	}
}

func TestOpenEmptyPathErrors(t *testing.T) {
	if _, err := Open("   "); err == nil {
		t.Error("empty path should error")
	}
}
