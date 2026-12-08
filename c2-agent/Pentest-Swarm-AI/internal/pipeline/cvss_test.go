package pipeline

import "testing"

func TestValidCVSSVector(t *testing.T) {
	if issues := ValidateCVSSVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"); len(issues) != 0 {
		t.Fatalf("valid vector flagged: %v", issues)
	}
}

func TestEmptyCVSSVectorIsValid(t *testing.T) {
	if issues := ValidateCVSSVector(""); issues != nil {
		t.Fatalf("empty vector should be valid, got %v", issues)
	}
}

func TestCVSSBadPrefix(t *testing.T) {
	if len(ValidateCVSSVector("AV:N/AC:L")) == 0 {
		t.Fatal("missing CVSS prefix should be flagged")
	}
}

func TestCVSSInvalidValueAndMissingMetric(t *testing.T) {
	// AV:Z invalid, and several metrics missing.
	issues := ValidateCVSSVector("CVSS:3.1/AV:Z/AC:L")
	if len(issues) < 2 {
		t.Fatalf("expected invalid-value + missing-metric issues, got %v", issues)
	}
}

func TestAuditIncludesCVSSVectorCheck(t *testing.T) {
	f := ReportFinding{
		Title: "x", Severity: SeverityHigh, CVSSScore: 7.5,
		CVSSVector: "CVSS:3.1/AV:N", Evidence: []Evidence{{}},
	}
	issues := AuditFinding(f)
	found := false
	for _, s := range issues {
		if len(s) > 12 && s[:12] == "cvss_vector:" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit should surface cvss_vector issues, got %v", issues)
	}
}
