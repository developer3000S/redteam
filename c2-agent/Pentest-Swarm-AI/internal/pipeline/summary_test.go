package pipeline

import (
	"strings"
	"testing"
)

func TestFindingsSummaryMarkdown(t *testing.T) {
	s := SummarizeFindings([]ReportFinding{
		{Severity: SeverityCritical, Verified: true},
		{Severity: SeverityHigh},
		{Severity: SeverityHigh},
		{Severity: "INFO"},
	})
	md := s.Markdown()

	// Header + fixed severity order, zero rows included.
	for _, want := range []string{
		"| Severity | Count |",
		"| Critical | 1 |",
		"| High | 2 |",
		"| Medium | 0 |",
		"| Low | 0 |",
		"| Informational | 1 |",
		"| **Total** | **4** |",
		"Verified: 1 of 4",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}

	// Deterministic: Critical row must precede High row.
	if strings.Index(md, "| Critical |") > strings.Index(md, "| High |") {
		t.Error("severity rows not in most-severe-first order")
	}
	// Deterministic across calls.
	if s.Markdown() != md {
		t.Error("Markdown must be deterministic")
	}
}

func TestFindingsSummaryMarkdownEmpty(t *testing.T) {
	md := SummarizeFindings(nil).Markdown()
	if !strings.Contains(md, "| **Total** | **0** |") || !strings.Contains(md, "Verified: 0 of 0") {
		t.Errorf("empty summary markdown unexpected:\n%s", md)
	}
}

func TestSummarizeFindings(t *testing.T) {
	findings := []ReportFinding{
		{Severity: SeverityCritical, OWASP: "A03:2021 Injection", Verified: true},
		{Severity: SeverityHigh, OWASP: "A03:2021 Injection"},
		{Severity: "INFO", OWASP: ""}, // normalized to informational, unmapped OWASP
		{Severity: SeverityHigh, OWASP: "A01:2021 Broken Access Control", Verified: true},
	}
	s := SummarizeFindings(findings)

	if s.Total != 4 {
		t.Fatalf("total=%d want 4", s.Total)
	}
	if s.BySeverity[SeverityHigh] != 2 {
		t.Errorf("high=%d want 2", s.BySeverity[SeverityHigh])
	}
	if s.BySeverity[SeverityCritical] != 1 {
		t.Errorf("critical=%d want 1", s.BySeverity[SeverityCritical])
	}
	if s.BySeverity[SeverityInformational] != 1 {
		t.Errorf("info (normalized)=%d want 1", s.BySeverity[SeverityInformational])
	}
	if s.ByOWASP["A03:2021 Injection"] != 2 {
		t.Errorf("injection=%d want 2", s.ByOWASP["A03:2021 Injection"])
	}
	if s.ByOWASP[owaspUnmapped] != 1 {
		t.Errorf("unmapped=%d want 1", s.ByOWASP[owaspUnmapped])
	}
	if s.Verified != 2 || s.Unverified != 2 {
		t.Errorf("verified=%d unverified=%d want 2/2", s.Verified, s.Unverified)
	}

	// Totals must reconcile.
	sevSum := 0
	for _, c := range s.BySeverity {
		sevSum += c
	}
	owaspSum := 0
	for _, c := range s.ByOWASP {
		owaspSum += c
	}
	if sevSum != s.Total || owaspSum != s.Total || s.Verified+s.Unverified != s.Total {
		t.Errorf("totals do not reconcile: sev=%d owasp=%d v+u=%d total=%d", sevSum, owaspSum, s.Verified+s.Unverified, s.Total)
	}
}

func TestSummarizeFindingsEmpty(t *testing.T) {
	s := SummarizeFindings(nil)
	if s.Total != 0 {
		t.Errorf("empty total=%d want 0", s.Total)
	}
	if s.BySeverity == nil || s.ByOWASP == nil {
		t.Error("maps must be non-nil even for empty input")
	}
	if len(s.BySeverity) != 0 || len(s.ByOWASP) != 0 {
		t.Error("maps should be empty for empty input")
	}
}
