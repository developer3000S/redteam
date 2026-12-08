package pipeline

import (
	"strings"
	"testing"
)

func sampleFindings() []ReportFinding {
	return []ReportFinding{
		{
			Title:              "Reflected XSS",
			Severity:           SeverityLow, // inconsistent with CVSS -> should become high
			CVSSScore:          7.1,
			CWE:                "CWE-79",
			AffectedComponents: []string{"https://x/search?q="},
			Evidence:           []Evidence{{Type: "http_response", Content: "<script>alert(1)"}},
			Remediation:        "Encode output.",
			References:         []string{"https://owasp.org/xss", "bad-url"},
		},
		{
			Title:              "SQL Injection",
			Severity:           SeverityCritical,
			CVSSScore:          9.8,
			CWE:                "CWE-89",
			AffectedComponents: []string{"https://x/item?id="},
			Verified:           true,
			VerifiedBy:         "oob-callback",
		},
	}
}

func TestRenderReportMarkdownComposition(t *testing.T) {
	findings := sampleFindings()
	// Snapshot to detect mutation of the caller's slice.
	origSev := findings[0].Severity
	origOWASP := findings[1].OWASP

	md := RenderReportMarkdown(findings, "My Report")

	// Header + summary table present.
	if !strings.HasPrefix(md, "# My Report") {
		t.Errorf("missing title header:\n%s", md)
	}
	if !strings.Contains(md, "| Severity | Count |") {
		t.Error("summary table missing")
	}
	if !strings.Contains(md, "Verified: 1 of 2") {
		t.Errorf("verified line wrong:\n%s", md)
	}

	// Critical finding must be rendered before the (now-high) XSS finding.
	iSQL := strings.Index(md, "SQL Injection")
	iXSS := strings.Index(md, "Reflected XSS")
	if iSQL == -1 || iXSS == -1 || iSQL > iXSS {
		t.Errorf("critical finding should sort first (SQL@%d, XSS@%d)", iSQL, iXSS)
	}

	// Composition evidence: severity made consistent (XSS low->high band),
	// OWASP backfilled from CWE, CWEName rendered.
	if !strings.Contains(md, "CWE-89 — SQL Injection") {
		t.Error("CWEName not rendered for CWE-89")
	}
	if !strings.Contains(md, "A03:2021 Injection") {
		t.Error("OWASP not backfilled from CWE")
	}
	if !strings.Contains(md, "✓verified") {
		t.Error("verified badge missing from one-liner")
	}
	// Invalid reference dropped; valid one kept.
	if strings.Contains(md, "bad-url") {
		t.Error("invalid reference should be dropped")
	}
	if !strings.Contains(md, "https://owasp.org/xss") {
		t.Error("valid reference missing")
	}

	// Caller's slice must be untouched.
	if findings[0].Severity != origSev || findings[1].OWASP != origOWASP {
		t.Error("RenderReportMarkdown mutated the caller's slice")
	}

	// Deterministic.
	if RenderReportMarkdown(findings, "My Report") != md {
		t.Error("render must be deterministic")
	}
}

func TestRenderReportMarkdownEmpty(t *testing.T) {
	md := RenderReportMarkdown(nil, "")
	if !strings.Contains(md, "# Penetration Test Report") {
		t.Errorf("default title missing:\n%s", md)
	}
	if !strings.Contains(md, "_No findings._") {
		t.Errorf("empty marker missing:\n%s", md)
	}
}

// Summary counts in the rendered table must match what SummarizeFindings reports
// after the same normalization (dedup/merge) the renderer applies.
func TestRenderSummaryCountsMatch(t *testing.T) {
	findings := []ReportFinding{
		{Title: "dup", CWE: "CWE-89", Severity: SeverityHigh, CVSSScore: 8.0, AffectedComponents: []string{"https://x/a"}},
		{Title: "dup2", CWE: "CWE-89", Severity: SeverityHigh, CVSSScore: 8.0, AffectedComponents: []string{"https://x/a"}}, // merges
		{Title: "other", CWE: "CWE-79", Severity: SeverityMedium, CVSSScore: 5.0, AffectedComponents: []string{"https://x/b"}},
	}
	md := RenderReportMarkdown(findings, "R")
	// After merge there are 2 findings total.
	if !strings.Contains(md, "| **Total** | **2** |") {
		t.Errorf("merged total should be 2:\n%s", md)
	}
}
