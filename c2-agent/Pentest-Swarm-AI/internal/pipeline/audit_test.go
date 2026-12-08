package pipeline

import "testing"

func TestAuditCleanFinding(t *testing.T) {
	f := ReportFinding{
		Title: "SQLi", Severity: SeverityCritical, CVSSScore: 9.8,
		CWE: "CWE-89", ATTACK: "T1190 Exploit Public-Facing Application",
		Verified: true, VerifiedBy: "live replay", Evidence: []Evidence{{}},
	}
	if issues := AuditFinding(f); len(issues) != 0 {
		t.Fatalf("clean finding should have no issues, got %v", issues)
	}
}

func TestAuditCatchesVerifiedWithoutReceipt(t *testing.T) {
	f := ReportFinding{Title: "x", Severity: SeverityHigh, CVSSScore: 7.5, Verified: true, Evidence: []Evidence{{}}}
	issues := AuditFinding(f)
	found := false
	for _, s := range issues {
		if s == "verified is true but verified_by (the proof receipt) is empty" {
			found = true
		}
	}
	if !found {
		t.Fatalf("should flag verified-without-receipt, got %v", issues)
	}
}

func TestAuditCatchesSeverityCVSSMismatch(t *testing.T) {
	f := ReportFinding{Title: "x", Severity: SeverityLow, CVSSScore: 9.5, Evidence: []Evidence{{}}}
	if len(AuditFinding(f)) == 0 {
		t.Fatal("low severity with 9.5 CVSS should be flagged")
	}
}

func TestAuditCatchesMalformedTaxonomy(t *testing.T) {
	f := ReportFinding{Title: "x", Severity: SeverityMedium, CVSSScore: 5.0, CWE: "89", ATTACK: "bad", Evidence: []Evidence{{}}}
	issues := AuditFinding(f)
	if len(issues) < 2 {
		t.Fatalf("malformed CWE + ATTACK should both flag, got %v", issues)
	}
}

func TestAuditFindingsFiltersClean(t *testing.T) {
	good := ReportFinding{Title: "ok", Severity: SeverityMedium, CVSSScore: 5.0, CWE: "CWE-79", Evidence: []Evidence{{}}}
	bad := ReportFinding{Title: "", Severity: SeverityMedium, CVSSScore: 5.0, Evidence: []Evidence{{}}}
	out := AuditFindings([]ReportFinding{good, bad})
	if len(out) != 1 {
		t.Fatalf("expected only the bad finding audited, got %d", len(out))
	}
}
