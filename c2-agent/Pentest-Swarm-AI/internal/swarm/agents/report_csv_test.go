package agents

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestRenderFindingsCSV(t *testing.T) {
	rep := &pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{
			{Title: "SQL Injection", Severity: pipeline.SeverityCritical, CVSSScore: 9.8, CWE: "CWE-89"},
		},
	}
	b, err := renderFindingsCSV(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, "SQL Injection") {
		t.Errorf("CSV should contain the finding title: %q", out)
	}
	// Must be CSV: a header row plus the finding row (>=2 lines).
	if n := strings.Count(strings.TrimSpace(out), "\n"); n < 1 {
		t.Errorf("CSV should have a header + at least one row, got %q", out)
	}
}

func TestRenderFindingsCSVEmpty(t *testing.T) {
	b, err := renderFindingsCSV(&pipeline.PentestReport{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(b)) == "" {
		t.Error("even an empty report should emit a CSV header")
	}
}
