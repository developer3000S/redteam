package report

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// TestToMarkdown_RendersStepsToReproduce pins D.10.3: the default markdown
// report must surface the copy-pasteable repro block, not just the H1/
// Bugcrowd submission templates.
func TestToMarkdown_RendersStepsToReproduce(t *testing.T) {
	report := &pipeline.PentestReport{
		Target: "acme.corp",
		Findings: []pipeline.ReportFinding{{
			Title:    "SQL injection in /search",
			Severity: pipeline.SeverityCritical,
			Reproduce: &pipeline.Reproduction{
				Command:           "sqlmap --batch -u 'https://acme.corp/search?q=1'",
				HTTPRequest:       "GET /search?q=1'+OR+1=1-- HTTP/1.1\r\nHost: acme.corp",
				ExpectedIndicator: "You have an error in your SQL syntax",
			},
		}},
	}

	md, err := NewRenderer().ToMarkdown(report)
	if err != nil {
		t.Fatalf("ToMarkdown: %v", err)
	}
	out := string(md)
	for _, want := range []string{
		"**Steps to Reproduce:**",
		"sqlmap --batch -u 'https://acme.corp/search?q=1'",
		"GET /search?q=1'+OR+1=1-- HTTP/1.1",
		"Expected indicator: `You have an error in your SQL syntax`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q\n---\n%s", want, out)
		}
	}
}

// A verified finding renders the VERIFIED badge with its oracle receipt; an
// unverified one renders no badge.
func TestToMarkdown_RendersVerifiedBadge(t *testing.T) {
	report := &pipeline.PentestReport{
		Target: "acme.corp",
		Findings: []pipeline.ReportFinding{
			{Title: "IDOR on /user/{id}", Severity: pipeline.SeverityHigh, Verified: true,
				VerifiedBy: "differential-response: attack 200 vs control 403"},
			{Title: "Verbose errors", Severity: pipeline.SeverityLow},
		},
	}
	out := mustMarkdown(t, report)
	if !strings.Contains(out, "✅ **VERIFIED**") || !strings.Contains(out, "attack 200 vs control 403") {
		t.Errorf("verified badge/receipt missing\n---\n%s", out)
	}
	// Exactly one per-finding badge (uppercase VERIFIED); the summary uses
	// lowercase "externally verified" and is checked separately below.
	if strings.Count(out, "VERIFIED") != 1 {
		t.Errorf("expected exactly one VERIFIED badge, got %d\n---\n%s", strings.Count(out, "VERIFIED"), out)
	}
	if !strings.Contains(out, "1 of 2 findings externally verified") {
		t.Errorf("verification summary line missing\n---\n%s", out)
	}
}

// With no verified findings, the summary line is omitted entirely.
func TestToMarkdown_NoVerificationSummaryWhenNone(t *testing.T) {
	report := &pipeline.PentestReport{
		Target:   "acme.corp",
		Findings: []pipeline.ReportFinding{{Title: "Verbose errors", Severity: pipeline.SeverityLow}},
	}
	if strings.Contains(mustMarkdown(t, report), "externally verified") {
		t.Error("summary line should be omitted when nothing is verified")
	}
}

func mustMarkdown(t *testing.T, r *pipeline.PentestReport) string {
	t.Helper()
	md, err := NewRenderer().ToMarkdown(r)
	if err != nil {
		t.Fatalf("ToMarkdown: %v", err)
	}
	return string(md)
}

// TestToMarkdown_RendersClassification pins D.10.1: OWASP + CWE labels show
// up in the report when present, and are omitted when not.
func TestToMarkdown_RendersClassification(t *testing.T) {
	withTags := &pipeline.PentestReport{Findings: []pipeline.ReportFinding{{
		Title: "SQL injection in /search", Severity: pipeline.SeverityCritical,
		OWASP: "A03:2021-Injection", CWE: "CWE-89", ATTACK: "T1190 Exploit Public-Facing Application",
	}}}
	md, err := NewRenderer().ToMarkdown(withTags)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "**Classification:** OWASP A03:2021-Injection · CWE-89 · ATT&CK T1190 Exploit Public-Facing Application") {
		t.Errorf("classification line missing:\n%s", md)
	}

	noTags := &pipeline.PentestReport{Findings: []pipeline.ReportFinding{{
		Title: "Some finding", Severity: pipeline.SeverityLow,
	}}}
	md2, _ := NewRenderer().ToMarkdown(noTags)
	if strings.Contains(string(md2), "Classification:") {
		t.Errorf("unexpected classification line for untagged finding:\n%s", md2)
	}
}

// TestToMarkdown_NoReproBlockWhenEmpty ensures we don't print an empty
// "Steps to Reproduce" header for findings with no repro content (e.g. a
// Reproduction carrying only Tools, or nil).
func TestToMarkdown_NoReproBlockWhenEmpty(t *testing.T) {
	for _, f := range []pipeline.ReportFinding{
		{Title: "no repro", Severity: pipeline.SeverityLow},
		{Title: "tools only", Severity: pipeline.SeverityLow, Reproduce: &pipeline.Reproduction{Tools: []string{"nuclei"}}},
	} {
		md, err := NewRenderer().ToMarkdown(&pipeline.PentestReport{Findings: []pipeline.ReportFinding{f}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(md), "Steps to Reproduce") {
			t.Errorf("%q: unexpected repro block for empty reproduction", f.Title)
		}
	}
}
