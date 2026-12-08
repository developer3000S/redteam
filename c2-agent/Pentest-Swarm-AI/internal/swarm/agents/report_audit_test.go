package agents

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestRenderFindingsAuditFlagsIssues(t *testing.T) {
	rep := &pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{
			// Verified without a receipt + no evidence -> at least two issues.
			{Title: "Bad Finding", Severity: pipeline.SeverityHigh, CVSSScore: 7.5, Verified: true},
		},
	}
	b, err := renderFindingsAudit(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, "1 of 1 findings have issues") {
		t.Errorf("audit header wrong:\n%s", out)
	}
	if !strings.Contains(out, "Bad Finding") {
		t.Errorf("audit should name the finding:\n%s", out)
	}
	if !strings.Contains(out, "verified_by") || !strings.Contains(out, "evidence") {
		t.Errorf("audit should list the known issues:\n%s", out)
	}
}

func TestRenderFindingsAuditClean(t *testing.T) {
	rep := &pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{
			{
				Title:     "Clean Finding",
				Severity:  pipeline.SeverityHigh,
				CVSSScore: 7.5, // band agrees with High
				Evidence:  []pipeline.Evidence{{Type: "http_response", Content: "proof"}},
			},
		},
	}
	b, err := renderFindingsAudit(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "No issues found.") {
		t.Errorf("a clean finding should produce no issues:\n%s", b)
	}
}
