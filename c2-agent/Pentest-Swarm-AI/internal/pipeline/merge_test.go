package pipeline

import "testing"

func TestMergeFindingsUnionsEvidenceAndKeepsStronger(t *testing.T) {
	a := ReportFinding{
		Title:              "SQLi in search",
		CWE:                "CWE-89",
		Severity:           SeverityMedium,
		CVSSScore:          6.5,
		CVSSVector:         "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
		Description:        "medium desc",
		AffectedComponents: []string{"https://x.test/search?q=1"},
		References:         []string{"https://cwe.mitre.org/89", "dup"},
		Evidence:           []Evidence{{Type: "http_response", Content: "ea"}},
	}
	b := ReportFinding{
		Title:              "SQL injection",
		CWE:                "CWE-89",
		Severity:           SeverityHigh,
		CVSSScore:          8.2,
		CVSSVector:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		AffectedComponents: []string{"https://x.test/search?q=2", "https://x.test/search?q=1"},
		References:         []string{"dup", "https://extra"},
		Evidence:           []Evidence{{Type: "http_response", Content: "eb"}, {Type: "http_response", Content: "ea"}},
		Verified:           true,
		VerifiedBy:         "oob-callback",
	}

	// Sanity: they must share a fingerprint for a merge to be meaningful.
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatalf("precondition: findings should share a fingerprint, got %s vs %s", a.Fingerprint(), b.Fingerprint())
	}

	m := MergeFindings(a, b)

	// Stronger finding's scalar values win.
	if m.CVSSScore != 8.2 {
		t.Errorf("CVSS: got %v want 8.2", m.CVSSScore)
	}
	if m.Severity != SeverityHigh {
		t.Errorf("severity: got %q want high", m.Severity)
	}
	if !m.Verified || m.VerifiedBy != "oob-callback" {
		t.Errorf("verification not preserved: %+v", m)
	}
	// Primary (b) had no description; backfilled from a.
	if m.Description != "medium desc" {
		t.Errorf("description not backfilled: %q", m.Description)
	}
	// Evidence union, de-duped by type+content: ea, eb (order: primary b first).
	if len(m.Evidence) != 2 {
		t.Errorf("evidence should union+dedup to 2, got %d (%+v)", len(m.Evidence), m.Evidence)
	}
	// Components union, de-duped (q=1 appears in both).
	if len(m.AffectedComponents) != 2 {
		t.Errorf("components should union+dedup to 2, got %d (%v)", len(m.AffectedComponents), m.AffectedComponents)
	}
	// References union, de-duped ("dup" shared).
	if len(m.References) != 3 {
		t.Errorf("references should union+dedup to 3, got %d (%v)", len(m.References), m.References)
	}
}

func TestMergeFindingsSymmetricOnScalars(t *testing.T) {
	a := ReportFinding{CWE: "CWE-79", Severity: SeverityLow, CVSSScore: 3.1, AffectedComponents: []string{"c"}}
	b := ReportFinding{CWE: "CWE-79", Severity: SeverityHigh, CVSSScore: 7.4, AffectedComponents: []string{"c"}}
	m1 := MergeFindings(a, b)
	m2 := MergeFindings(b, a)
	if m1.CVSSScore != m2.CVSSScore || m1.Severity != m2.Severity {
		t.Errorf("merge should pick the same stronger scalars regardless of order: %+v vs %+v", m1, m2)
	}
	if m1.CVSSScore != 7.4 || m1.Severity != SeverityHigh {
		t.Errorf("stronger values not kept: %+v", m1)
	}
}

func TestDedupAndMerge(t *testing.T) {
	findings := []ReportFinding{
		{Title: "A", CWE: "CWE-89", Severity: SeverityMedium, CVSSScore: 6.0, AffectedComponents: []string{"https://x/a"}, Evidence: []Evidence{{Content: "1"}}},
		{Title: "B", CWE: "CWE-89", Severity: SeverityHigh, CVSSScore: 8.0, AffectedComponents: []string{"https://x/a"}, Evidence: []Evidence{{Content: "2"}}},
		{Title: "C", CWE: "CWE-79", Severity: SeverityLow, CVSSScore: 3.0, AffectedComponents: []string{"https://x/b"}},
	}
	out := DedupAndMerge(findings)
	if len(out) != 2 {
		t.Fatalf("expected 2 merged groups, got %d", len(out))
	}
	// The CWE-89 group merged: strongest CVSS kept, both evidence preserved.
	var sqli *ReportFinding
	for i := range out {
		if out[i].CWE == "CWE-89" {
			sqli = &out[i]
		}
	}
	if sqli == nil {
		t.Fatal("CWE-89 group missing")
	}
	if sqli.CVSSScore != 8.0 {
		t.Errorf("merged CVSS: got %v want 8.0", sqli.CVSSScore)
	}
	if len(sqli.Evidence) != 2 {
		t.Errorf("merged evidence should be 2, got %d", len(sqli.Evidence))
	}
}
