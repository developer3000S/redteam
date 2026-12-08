package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decisionlog"
)

func decisionsFixture(base time.Time) []decisionlog.Decision {
	return []decisionlog.Decision{
		{ID: uuid.New(), Time: base.Add(-2 * time.Minute), Agent: "recon", Hypothesis: "subdomains exist", Action: "enumerate", Why: "wide surface", Result: "found 3", TokensUsed: 100},
		{ID: uuid.New(), Time: base, Agent: "exploit", Hypothesis: "BOLA on /orders", Action: "replay id", Why: "idor pattern", Result: "confirmed", TokensUsed: 250},
		{ID: uuid.New(), Time: base.Add(-1 * time.Minute), Agent: "recon", Hypothesis: "tech fingerprint", Action: "probe headers", TokensUsed: 50},
	}
}

func TestSaveListDecisionsRoundTripOrderingLimit(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	cid := uuid.New()
	base := time.Now().UTC().Truncate(time.Second)

	if err := s.SaveDecisions(ctx, cid, decisionsFixture(base)); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListDecisions(ctx, cid, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d decisions want 3", len(got))
	}
	// Most-recent-first: exploit (base) then recon(-1m) then recon(-2m).
	if got[0].Agent != "exploit" || got[2].Agent != "recon" {
		t.Errorf("wrong order: %s ... %s", got[0].Agent, got[2].Agent)
	}
	// Fields round-trip.
	if got[0].Hypothesis != "BOLA on /orders" || got[0].Result != "confirmed" || got[0].TokensUsed != 250 {
		t.Errorf("decision fields not preserved: %+v", got[0])
	}
	if got[0].CampaignID != cid {
		t.Errorf("campaign id not set: %s", got[0].CampaignID)
	}

	// Limit.
	limited, err := s.ListDecisions(ctx, cid, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 {
		t.Errorf("limit=2 returned %d", len(limited))
	}
}

func TestListDecisionsEmptyAndNilSave(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	cid := uuid.New()
	// Saving nothing is a no-op, not an error.
	if err := s.SaveDecisions(ctx, cid, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListDecisions(ctx, cid, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected no decisions, got %d", len(got))
	}
}

func TestSaveDecisionsAssignsNilID(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	cid := uuid.New()
	if err := s.SaveDecisions(ctx, cid, []decisionlog.Decision{{Agent: "recon", Action: "x"}}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.ListDecisions(ctx, cid, 0)
	if len(got) != 1 || got[0].ID == uuid.Nil {
		t.Errorf("nil-ID decision should get a fresh id: %+v", got)
	}
}

func TestDecisionsSurviveReopen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "dec.db")
	cid := uuid.New()
	base := time.Now().UTC().Truncate(time.Second)

	s1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.SaveDecisions(ctx, cid, decisionsFixture(base)); err != nil {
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
	got, err := s2.ListDecisions(ctx, cid, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Errorf("decisions lost across reopen: got %d want 3", len(got))
	}
}
