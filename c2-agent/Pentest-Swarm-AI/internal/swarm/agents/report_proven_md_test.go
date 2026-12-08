package agents

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestRenderProvenMarkdown(t *testing.T) {
	rep := &pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{
			{Title: "Proven SQLi", Severity: pipeline.SeverityCritical, CVSSScore: 9.8, CWE: "CWE-89", Verified: true, VerifiedBy: "oob-callback"},
			{Title: "Unproven XSS", Severity: pipeline.SeverityHigh, CWE: "CWE-79"},
		},
	}
	b, err := renderProvenMarkdown(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, "Proven findings") {
		t.Errorf("missing title:\n%s", out)
	}
	if !strings.Contains(out, "Proven SQLi") {
		t.Errorf("verified finding should be included:\n%s", out)
	}
	// The unverified finding must be excluded from the proven lane.
	if strings.Contains(out, "Unproven XSS") {
		t.Errorf("unverified finding must NOT appear in proven report:\n%s", out)
	}
}

func TestRenderProvenMarkdownNoneProven(t *testing.T) {
	rep := &pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{{Title: "x", Severity: pipeline.SeverityLow}},
	}
	b, err := renderProvenMarkdown(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "_No findings._") {
		t.Errorf("no-proven report should show the empty marker:\n%s", b)
	}
}
