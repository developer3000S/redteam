package agents

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestRenderFindingsStats(t *testing.T) {
	rep := &pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{
			{Title: "SQLi", Severity: pipeline.SeverityCritical, Verified: true, OWASP: "A03:2021 Injection"},
			{Title: "XSS", Severity: pipeline.SeverityHigh, OWASP: "A03:2021 Injection"},
			{Title: "Info", Severity: pipeline.SeverityMedium},
		},
	}
	b, err := renderFindingsStats(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, want := range []string{
		"3 findings",
		"1 critical",
		"1 verified",
		"A03:2021 Injection", // top OWASP
		"| Severity | Count |",
		"| **Total** | **3** |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stats output missing %q:\n%s", want, out)
		}
	}
}

func TestRenderFindingsStatsEmpty(t *testing.T) {
	b, err := renderFindingsStats(&pipeline.PentestReport{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "0 findings") {
		t.Errorf("empty stats should report 0 findings:\n%s", b)
	}
}
