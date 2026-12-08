package pipeline

import "testing"

func TestEnforceSeverityConsistency(t *testing.T) {
	findings := []ReportFinding{
		{Title: "under-rated", Severity: SeverityLow, CVSSScore: 9.8},     // -> critical
		{Title: "over-rated", Severity: SeverityCritical, CVSSScore: 5.3}, // -> medium
		{Title: "already-ok", Severity: SeverityHigh, CVSSScore: 7.5},     // unchanged
		{Title: "no-score", Severity: SeverityCritical, CVSSScore: 0},     // left alone
		{Title: "info-spelling", Severity: "INFO", CVSSScore: 0},          // left alone (no score)
	}
	changed := EnforceSeverityConsistency(findings)
	if changed != 2 {
		t.Fatalf("changed=%d want 2", changed)
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("under-rated: got %q want critical", findings[0].Severity)
	}
	if findings[1].Severity != SeverityMedium {
		t.Errorf("over-rated: got %q want medium", findings[1].Severity)
	}
	if findings[2].Severity != SeverityHigh {
		t.Errorf("already-ok should be unchanged, got %q", findings[2].Severity)
	}
	if findings[3].Severity != SeverityCritical {
		t.Errorf("no-score should be left alone, got %q", findings[3].Severity)
	}
}

// Idempotence: running it again makes no further changes.
func TestEnforceSeverityConsistencyIdempotent(t *testing.T) {
	findings := []ReportFinding{
		{Severity: SeverityLow, CVSSScore: 9.8},
		{Severity: SeverityCritical, CVSSScore: 5.3},
	}
	EnforceSeverityConsistency(findings)
	if again := EnforceSeverityConsistency(findings); again != 0 {
		t.Fatalf("second pass changed %d, want 0 (not idempotent)", again)
	}
}

// A normalized spelling that already matches the band must not count as a change.
func TestEnforceSeverityConsistencyNormalizedNoChange(t *testing.T) {
	findings := []ReportFinding{{Severity: "High", CVSSScore: 7.5}}
	if changed := EnforceSeverityConsistency(findings); changed != 0 {
		t.Fatalf("normalized-equal severity should not change, got %d", changed)
	}
	if findings[0].Severity != "High" {
		t.Errorf("value should be left as-is when band already agrees, got %q", findings[0].Severity)
	}
}
