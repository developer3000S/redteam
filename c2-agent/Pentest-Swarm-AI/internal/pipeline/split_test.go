package pipeline

import "testing"

func TestSplitByVerification(t *testing.T) {
	findings := []ReportFinding{
		{Title: "A", Severity: SeverityCritical, Verified: true},
		{Title: "B", Severity: SeverityHigh},
		{Title: "C", Severity: SeverityMedium, Verified: true},
		{Title: "D", Severity: SeverityLow},
	}
	proven, potential := SplitByVerification(findings)

	if len(proven) != 2 || proven[0].Title != "A" || proven[1].Title != "C" {
		t.Errorf("proven lane wrong: %+v", proven)
	}
	if len(potential) != 2 || potential[0].Title != "B" || potential[1].Title != "D" {
		t.Errorf("potential lane wrong: %+v", potential)
	}
	// Severity order preserved within the proven lane (critical before medium).
	if proven[0].Severity.Rank() < proven[1].Severity.Rank() {
		t.Error("proven lane lost severity order")
	}
	// Input slice must not be mutated.
	if findings[0].Title != "A" || len(findings) != 4 {
		t.Error("input slice was modified")
	}
}

func TestSplitByVerificationEdges(t *testing.T) {
	if p, q := SplitByVerification(nil); p != nil || q != nil {
		t.Errorf("nil input should give nil lanes, got %v / %v", p, q)
	}
	// All unverified.
	all := []ReportFinding{{Title: "x"}, {Title: "y"}}
	proven, potential := SplitByVerification(all)
	if len(proven) != 0 || len(potential) != 2 {
		t.Errorf("all-unverified split wrong: %d / %d", len(proven), len(potential))
	}
}
