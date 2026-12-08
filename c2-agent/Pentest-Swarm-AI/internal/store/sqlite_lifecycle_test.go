package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// weaknessFinding builds a finding with a stable fingerprint.
func weaknessFinding(cwe, component, title string) pipeline.ReportFinding {
	return pipeline.ReportFinding{
		ID:                 uuid.New(),
		Title:              title,
		Severity:           pipeline.SeverityHigh,
		CWE:                cwe,
		AffectedComponents: []string{component},
	}
}

func TestUpsertFindingsDedupsByFingerprint(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	impl := s.(*sqliteStore)

	cid := uuid.New()
	clock := time.Now().UTC().Truncate(time.Second)
	impl.now = func() time.Time { return clock }

	f := weaknessFinding("CWE-89", "https://x/search?q=", "SQLi v1")

	// First run: inserts one weakness.
	ins, err := s.UpsertFindings(ctx, cid, []pipeline.ReportFinding{f})
	if err != nil {
		t.Fatal(err)
	}
	if ins != 1 {
		t.Fatalf("first upsert inserted=%d want 1", ins)
	}

	// Second run, later time, same weakness (fresh ID, updated title): updates
	// in place, no new row.
	clock = clock.Add(1 * time.Hour)
	f2 := weaknessFinding("CWE-89", "https://x/search?q=", "SQLi v2")
	// Sanity: must share the fingerprint.
	if f.Fingerprint() != f2.Fingerprint() {
		t.Fatalf("precondition: fingerprints differ (%s vs %s)", f.Fingerprint(), f2.Fingerprint())
	}
	ins, err = s.UpsertFindings(ctx, cid, []pipeline.ReportFinding{f2})
	if err != nil {
		t.Fatal(err)
	}
	if ins != 0 {
		t.Fatalf("second upsert inserted=%d want 0 (dedup)", ins)
	}

	ws, err := s.ListWeaknesses(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 1 {
		t.Fatalf("expected a single deduped weakness, got %d", len(ws))
	}
	w := ws[0]
	if w.SeenCount != 2 {
		t.Errorf("seen_count=%d want 2", w.SeenCount)
	}
	if !w.LastSeen.After(w.FirstSeen) {
		t.Errorf("last_seen (%v) should be after first_seen (%v)", w.LastSeen, w.FirstSeen)
	}
	if w.Title != "SQLi v2" {
		t.Errorf("title should refresh to latest instance, got %q", w.Title)
	}
	if w.Status != StatusOpen {
		t.Errorf("status=%q want open", w.Status)
	}
}

func TestUpsertFindingsDistinctWeaknesses(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	cid := uuid.New()
	ins, err := s.UpsertFindings(ctx, cid, []pipeline.ReportFinding{
		weaknessFinding("CWE-89", "https://x/a", "SQLi"),
		weaknessFinding("CWE-79", "https://x/b", "XSS"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ins != 2 {
		t.Fatalf("inserted=%d want 2", ins)
	}
	ws, _ := s.ListWeaknesses(ctx, cid)
	if len(ws) != 2 {
		t.Fatalf("got %d weaknesses want 2", len(ws))
	}
}

func TestSetWeaknessStatusClosed(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	cid := uuid.New()
	f := weaknessFinding("CWE-89", "https://x/a", "SQLi")
	if _, err := s.UpsertFindings(ctx, cid, []pipeline.ReportFinding{f}); err != nil {
		t.Fatal(err)
	}

	if err := s.SetWeaknessStatus(ctx, cid, f.Fingerprint(), StatusClosed); err != nil {
		t.Fatal(err)
	}
	ws, _ := s.ListWeaknesses(ctx, cid)
	if len(ws) != 1 || ws[0].Status != StatusClosed {
		t.Fatalf("weakness should be closed, got %+v", ws)
	}

	// Unknown weakness -> ErrNotFound.
	if err := s.SetWeaknessStatus(ctx, cid, "deadbeef", StatusClosed); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown weakness should return ErrNotFound, got %v", err)
	}
}

func TestListWeaknessesEmpty(t *testing.T) {
	ws, err := openTestStore(t).ListWeaknesses(context.Background(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 0 {
		t.Errorf("no weaknesses expected, got %d", len(ws))
	}
}
