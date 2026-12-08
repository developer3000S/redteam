package pipeline

import "testing"

func TestSeverityFromCVSSBands(t *testing.T) {
	cases := map[float64]Severity{
		9.8: SeverityCritical, 9.0: SeverityCritical,
		8.9: SeverityHigh, 7.0: SeverityHigh,
		6.9: SeverityMedium, 4.0: SeverityMedium,
		3.9: SeverityLow, 0.1: SeverityLow,
		0.0: SeverityInformational,
	}
	for score, want := range cases {
		if got := SeverityFromCVSS(score); got != want {
			t.Errorf("SeverityFromCVSS(%.1f)=%s want %s", score, got, want)
		}
	}
}

func TestSeverityNormalizeAndRank(t *testing.T) {
	if Severity("INFO").Normalize() != SeverityInformational {
		t.Error("INFO should normalize to informational")
	}
	if Severity("Moderate").Normalize() != SeverityMedium {
		t.Error("Moderate should normalize to medium")
	}
	if SeverityCritical.Rank() <= SeverityHigh.Rank() {
		t.Error("critical must outrank high")
	}
	if Severity("bogus").Rank() != -1 {
		t.Error("unknown severity should rank -1")
	}
}

func TestSortFindingsBySeverity(t *testing.T) {
	fs := []ReportFinding{
		{Title: "b", Severity: SeverityLow, CVSSScore: 3.0},
		{Title: "a", Severity: SeverityCritical, CVSSScore: 9.1},
		{Title: "c", Severity: SeverityHigh, CVSSScore: 8.0},
		{Title: "d", Severity: SeverityHigh, CVSSScore: 7.5},
	}
	SortFindingsBySeverity(fs)
	if fs[0].Severity != SeverityCritical || fs[1].Title != "c" || fs[3].Severity != SeverityLow {
		t.Fatalf("bad order: %+v", fs)
	}
}
