package pipeline

import "testing"

func TestTrendBetween(t *testing.T) {
	prev := []ReportFinding{
		{Title: "SQLi", CWE: "CWE-89", Severity: SeverityCritical, AffectedComponents: []string{"https://a.test/s"}},
		{Title: "XSS", CWE: "CWE-79", Severity: SeverityMedium, AffectedComponents: []string{"https://a.test/x"}},
	}
	curr := []ReportFinding{
		// SQLi persists (same fingerprint: CWE-89 + same endpoint)
		{Title: "SQL Injection", CWE: "CWE-89", Severity: SeverityCritical, AffectedComponents: []string{"https://a.test/s"}},
		// a new critical SSRF appears; XSS is fixed (gone)
		{Title: "SSRF", CWE: "CWE-918", Severity: SeverityCritical, AffectedComponents: []string{"https://a.test/f"}},
	}
	tr := TrendBetween(prev, curr)
	if tr.Persisted != 1 || tr.Added != 1 || tr.Fixed != 1 {
		t.Fatalf("diff counts wrong: %+v", tr)
	}
	if tr.NewCritical != 1 {
		t.Errorf("the added SSRF is critical: %+v", tr)
	}
	if tr.NetChange != 0 || tr.PrevTotal != 2 || tr.CurrTotal != 2 {
		t.Errorf("totals wrong: %+v", tr)
	}
}

func TestTrendEmpty(t *testing.T) {
	tr := TrendBetween(nil, nil)
	if tr.Added != 0 || tr.Fixed != 0 || tr.Persisted != 0 {
		t.Fatalf("empty trend wrong: %+v", tr)
	}
}
