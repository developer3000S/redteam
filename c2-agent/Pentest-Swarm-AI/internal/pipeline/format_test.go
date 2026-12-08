package pipeline

import (
	"strings"
	"testing"
)

func TestFindingOneLineVerified(t *testing.T) {
	f := ReportFinding{
		Title:              "SQL Injection",
		Severity:           SeverityCritical,
		CVSSScore:          9.8,
		CWE:                "CWE-89",
		AffectedComponents: []string{"https://x/search?q="},
		Verified:           true,
	}
	got := FindingOneLine(f)
	want := "[CRITICAL] SQL Injection — https://x/search?q= (CWE-89, CVSS 9.8) ✓verified"
	if got != want {
		t.Errorf("FindingOneLine()=%q\nwant %q", got, want)
	}
}

func TestFindingOneLineUnverifiedOmitsBadge(t *testing.T) {
	f := ReportFinding{Title: "XSS", Severity: SeverityMedium, CWE: "CWE-79"}
	got := FindingOneLine(f)
	if strings.Contains(got, "verified") {
		t.Errorf("unverified finding must omit the badge, got %q", got)
	}
	want := "[MEDIUM] XSS (CWE-79)"
	if got != want {
		t.Errorf("FindingOneLine()=%q want %q", got, want)
	}
}

func TestFindingOneLineMinimal(t *testing.T) {
	// No component, no CWE, no CVSS: just severity + title, no parens, no dash.
	got := FindingOneLine(ReportFinding{Title: "Something", Severity: SeverityLow})
	if got != "[LOW] Something" {
		t.Errorf("got %q want %q", got, "[LOW] Something")
	}
}

func TestFindingOneLineEdgeCases(t *testing.T) {
	// Empty title and unrecognized severity still produce a stable line.
	got := FindingOneLine(ReportFinding{Severity: "weird"})
	if !strings.HasPrefix(got, "[WEIRD] (untitled)") {
		t.Errorf("got %q, want stable fallback line", got)
	}
	// Deterministic: same input -> same output.
	f := ReportFinding{Title: "T", Severity: SeverityHigh, CWE: "CWE-22", CVSSScore: 7.5}
	first := FindingOneLine(f)
	second := FindingOneLine(f)
	if first != second {
		t.Error("FindingOneLine must be deterministic")
	}
	// No newlines in output.
	if strings.ContainsAny(FindingOneLine(f), "\n\r") {
		t.Error("output must be single-line")
	}
}
