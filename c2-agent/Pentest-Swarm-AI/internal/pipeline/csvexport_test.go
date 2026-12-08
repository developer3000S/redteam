package pipeline

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestFindingsCSV(t *testing.T) {
	id := uuid.New()
	findings := []ReportFinding{
		{
			ID:                 id,
			Title:              "SQL Injection, with comma",
			Severity:           SeverityCritical,
			CVSSScore:          9.8,
			CWE:                "CWE-89",
			OWASP:              "A03:2021 Injection",
			Verified:           true,
			AffectedComponents: []string{"https://x/a", "https://x/b"},
			References:         []string{"https://ref"},
		},
	}
	out := FindingsCSV(findings)

	// Must parse as well-formed CSV.
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("output is not valid CSV: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected header + 1 row, got %d records", len(recs))
	}
	if strings.Join(recs[0], ",") != strings.Join(csvHeader, ",") {
		t.Errorf("header mismatch: %v", recs[0])
	}
	row := recs[1]
	if row[0] != id.String() {
		t.Errorf("id col = %q want %q", row[0], id.String())
	}
	if row[1] != "SQL Injection, with comma" { // comma survived quoting
		t.Errorf("title col = %q", row[1])
	}
	if row[2] != "critical" || row[3] != "9.8" {
		t.Errorf("severity/cvss cols = %q/%q", row[2], row[3])
	}
	if row[5] != "SQL Injection" { // cwe_name via CWEName
		t.Errorf("cwe_name col = %q want SQL Injection", row[5])
	}
	if row[8] != "true" {
		t.Errorf("verified col = %q want true", row[8])
	}
	if row[9] != "https://x/a; https://x/b" {
		t.Errorf("components col = %q", row[9])
	}
}

func TestFindingsCSVEmpty(t *testing.T) {
	out := FindingsCSV(nil)
	// Header only, single line.
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV: %v", err)
	}
	if len(recs) != 1 || len(recs[0]) != len(csvHeader) {
		t.Errorf("empty export should be header-only, got %d records", len(recs))
	}
}

func TestFindingsCSVDeterministic(t *testing.T) {
	findings := []ReportFinding{{Title: "a", Severity: SeverityLow}, {Title: "b", Severity: SeverityHigh}}
	first := FindingsCSV(findings)
	second := FindingsCSV(findings)
	if first != second {
		t.Error("FindingsCSV must be deterministic")
	}
}
