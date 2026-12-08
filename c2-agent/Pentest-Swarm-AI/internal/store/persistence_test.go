package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// TestReopenPersistsData writes to a file-backed store, closes it, reopens the
// SAME file, and confirms the data survived and the schema migration did not
// wipe or error on an existing database.
func TestReopenPersistsData(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "store.db")

	cid := uuid.New()
	campaign := pipeline.Campaign{ID: cid, Name: "run-1", Target: "acme.example.com", CreatedAt: time.Now().UTC().Truncate(time.Second)}
	rep := &pipeline.PentestReport{ID: uuid.New(), CampaignID: cid, Target: "acme.example.com",
		Findings: []pipeline.ReportFinding{{Title: "SQLi", Severity: pipeline.SeverityCritical, CWE: "CWE-89"}}}
	wk := weaknessFinding("CWE-89", "https://x/a", "SQLi")

	// First session: write everything, then close.
	{
		s, err := Open(dbPath)
		if err != nil {
			t.Fatalf("open #1: %v", err)
		}
		if err := s.SaveCampaign(ctx, campaign); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveReport(ctx, cid, rep); err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpsertFindings(ctx, cid, []pipeline.ReportFinding{wk}); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("close #1: %v", err)
		}
	}

	// Second session: reopen the SAME file. Migration must be a no-op, not wipe.
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })

	gotCampaign, err := s2.GetCampaign(ctx, cid)
	if err != nil {
		t.Fatalf("campaign lost across reopen: %v", err)
	}
	if gotCampaign.Name != "run-1" {
		t.Errorf("campaign data changed across reopen: %+v", gotCampaign)
	}

	gotReport, err := s2.GetReport(ctx, cid)
	if err != nil {
		t.Fatalf("report lost across reopen: %v", err)
	}
	if len(gotReport.Findings) != 1 || gotReport.Findings[0].Title != "SQLi" {
		t.Errorf("report findings changed across reopen: %+v", gotReport.Findings)
	}

	ws, err := s2.ListWeaknesses(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 1 || ws[0].Fingerprint != wk.Fingerprint() {
		t.Errorf("weakness lost across reopen: %+v", ws)
	}

	list, err := s2.ListCampaigns(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].FindingCount != 1 {
		t.Errorf("campaign listing wrong after reopen: %+v", list)
	}
}

// TestOpenExistingThenUpsertAccumulates proves a reopened DB keeps accumulating
// the lifecycle (seen_count grows across sessions) rather than resetting.
func TestOpenExistingThenUpsertAccumulates(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "acc.db")
	cid := uuid.New()
	wk := weaknessFinding("CWE-89", "https://x/a", "SQLi")

	s1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.UpsertFindings(ctx, cid, []pipeline.ReportFinding{wk}); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("close s1: %v", err)
	}

	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if _, err := s2.UpsertFindings(ctx, cid, []pipeline.ReportFinding{wk}); err != nil {
		t.Fatal(err)
	}
	ws, _ := s2.ListWeaknesses(ctx, cid)
	if len(ws) != 1 || ws[0].SeenCount != 2 {
		t.Errorf("seen_count should accumulate across sessions, got %+v", ws)
	}
}
