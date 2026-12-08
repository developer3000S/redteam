package agents

import (
	"encoding/json"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestRenderFindingsJSON(t *testing.T) {
	rep := &pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{
			{Title: "SQL Injection", Severity: pipeline.SeverityCritical, CVSSScore: 9.8, CWE: "CWE-89"},
			{Title: "Reflected XSS", Severity: pipeline.SeverityMedium, CWE: "CWE-79"},
		},
	}
	b, err := renderFindingsJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	// Must be the findings ARRAY (not the full report object).
	var got []pipeline.ReportFinding
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("output is not a JSON findings array: %v\n%s", err, b)
	}
	if len(got) != 2 || got[0].Title != "SQL Injection" || got[1].CWE != "CWE-79" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestRenderFindingsJSONEmpty(t *testing.T) {
	b, err := renderFindingsJSON(&pipeline.PentestReport{})
	if err != nil {
		t.Fatal(err)
	}
	// nil findings marshal to JSON null; it must still be valid JSON.
	var got []pipeline.ReportFinding
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("empty report should emit valid JSON: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no findings, got %d", len(got))
	}
}
