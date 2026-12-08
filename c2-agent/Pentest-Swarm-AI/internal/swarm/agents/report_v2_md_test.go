package agents

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestRenderReportV2Markdown(t *testing.T) {
	rep := &pipeline.PentestReport{
		Target: "acme.example.com",
		Findings: []pipeline.ReportFinding{
			{Title: "SQL Injection", Severity: pipeline.SeverityCritical, CVSSScore: 9.8, CWE: "CWE-89", AffectedComponents: []string{"https://x/item?id="}},
		},
	}
	b, err := renderReportV2Markdown(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	// Titled by the campaign target.
	if !strings.Contains(out, "# acme.example.com") {
		t.Errorf("v2 report should be titled by target:\n%s", out)
	}
	// Renders the known finding + composed summary table.
	if !strings.Contains(out, "SQL Injection") || !strings.Contains(out, "| Severity | Count |") {
		t.Errorf("v2 report missing finding or summary:\n%s", out)
	}
	// Deterministic.
	b2, _ := renderReportV2Markdown(rep)
	if out != string(b2) {
		t.Error("renderReportV2Markdown must be deterministic")
	}
}

func TestRenderReportV2MarkdownEmpty(t *testing.T) {
	b, err := renderReportV2Markdown(&pipeline.PentestReport{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "_No findings._") {
		t.Errorf("empty v2 report should show the empty marker:\n%s", b)
	}
}
