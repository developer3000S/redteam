package pipeline

import (
	"strings"
	"testing"
)

func TestStatsLine(t *testing.T) {
	s := SummarizeFindings([]ReportFinding{
		{Severity: SeverityCritical, OWASP: "A03:2021 Injection", Verified: true},
		{Severity: SeverityHigh, OWASP: "A03:2021 Injection"},
		{Severity: SeverityHigh, OWASP: "A01:2021 Broken Access Control", Verified: true},
		{Severity: SeverityMedium},
	})
	line := s.StatsLine()
	want := "4 findings: 1 critical, 2 high, 1 medium · 2 verified · top OWASP: A03:2021 Injection"
	if line != want {
		t.Errorf("StatsLine()=%q\nwant %q", line, want)
	}
	// No newlines; deterministic.
	if strings.ContainsAny(line, "\n\r") {
		t.Error("stats line must be single-line")
	}
	if s.StatsLine() != line {
		t.Error("StatsLine must be deterministic")
	}
}

func TestStatsLineEmpty(t *testing.T) {
	line := SummarizeFindings(nil).StatsLine()
	if line != "0 findings · 0 verified" {
		t.Errorf("empty StatsLine()=%q", line)
	}
}

func TestStatsLineNoOWASP(t *testing.T) {
	// All unmapped -> no top OWASP clause.
	s := SummarizeFindings([]ReportFinding{{Severity: SeverityLow}})
	line := s.StatsLine()
	if strings.Contains(line, "OWASP") {
		t.Errorf("unmapped findings should omit OWASP clause, got %q", line)
	}
	if line != "1 findings: 1 low · 0 verified" {
		t.Errorf("got %q", line)
	}
}

func TestTopOWASPTieBreak(t *testing.T) {
	// Two categories tie at 1; alphabetical winner is A01... (< A03...).
	m := map[string]int{"A03:2021 Injection": 1, "A01:2021 Broken Access Control": 1, owaspUnmapped: 5}
	if got := topOWASP(m); got != "A01:2021 Broken Access Control" {
		t.Errorf("tie-break: got %q want A01...", got)
	}
}
