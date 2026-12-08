package decisionlog

import (
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDecisionsCSV(t *testing.T) {
	id := uuid.New()
	decs := []Decision{
		{ID: id, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Agent: "recon",
			Hypothesis: "has, comma", Action: "enumerate", Why: "wide", Result: "ok", TokensUsed: 42},
	}
	out := DecisionsCSV(decs)

	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("not valid CSV: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected header + 1 row, got %d", len(recs))
	}
	if strings.Join(recs[0], ",") != strings.Join(decisionsCSVHeader, ",") {
		t.Errorf("header mismatch: %v", recs[0])
	}
	row := recs[1]
	if row[0] != id.String() {
		t.Errorf("id col = %q", row[0])
	}
	if row[1] != "2026-01-02T03:04:05Z" {
		t.Errorf("time col = %q", row[1])
	}
	if row[2] != "recon" || row[3] != "has, comma" || row[7] != "42" {
		t.Errorf("row fields wrong: %v", row)
	}
}

func TestDecisionsCSVEmpty(t *testing.T) {
	out := DecisionsCSV(nil)
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV: %v", err)
	}
	if len(recs) != 1 || len(recs[0]) != len(decisionsCSVHeader) {
		t.Errorf("empty export should be header-only, got %d records", len(recs))
	}
}

func TestDecisionsCSVZeroTime(t *testing.T) {
	// A zero time renders an empty cell, not a 0001 date.
	out := DecisionsCSV([]Decision{{ID: uuid.New(), Agent: "x"}})
	recs, _ := csv.NewReader(strings.NewReader(out)).ReadAll()
	if recs[1][1] != "" {
		t.Errorf("zero time should be empty, got %q", recs[1][1])
	}
}
