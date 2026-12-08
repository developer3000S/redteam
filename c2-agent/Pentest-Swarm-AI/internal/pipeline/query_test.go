package pipeline

import "testing"

func querySampleFindings() []ReportFinding {
	return []ReportFinding{
		{Title: "SQLi", Severity: SeverityCritical, CWE: "CWE-89", OWASP: "A03:2021 Injection", Verified: true, AffectedComponents: []string{"https://a.test/search"}},
		{Title: "XSS", Severity: SeverityMedium, CWE: "CWE-79", OWASP: "A03:2021 Injection", AffectedComponents: []string{"https://b.test/p"}},
		{Title: "Open redirect", Severity: SeverityLow, CWE: "CWE-601", OWASP: "A01:2021 Broken Access Control", AffectedComponents: []string{"https://a.test/go"}},
	}
}

func TestFilterByMinSeverity(t *testing.T) {
	got := FilterFindings(querySampleFindings(), FindingFilter{MinSeverity: SeverityHigh})
	if len(got) != 1 || got[0].Title != "SQLi" {
		t.Fatalf("min-severity high should keep only SQLi, got %+v", got)
	}
}

func TestFilterVerifiedAndCWEAndOWASPAndHost(t *testing.T) {
	fs := querySampleFindings()
	if g := FilterFindings(fs, FindingFilter{VerifiedOnly: true}); len(g) != 1 || g[0].Title != "SQLi" {
		t.Errorf("verified-only wrong: %+v", g)
	}
	if g := FilterFindings(fs, FindingFilter{CWE: "79"}); len(g) != 1 || g[0].Title != "XSS" {
		t.Errorf("cwe filter wrong: %+v", g)
	}
	if g := FilterFindings(fs, FindingFilter{OWASP: "A03"}); len(g) != 2 {
		t.Errorf("owasp filter wrong: %+v", g)
	}
	if g := FilterFindings(fs, FindingFilter{Host: "a.test"}); len(g) != 2 {
		t.Errorf("host filter should match 2 on a.test, got %+v", g)
	}
}

func TestFilterZeroValueMatchesAll(t *testing.T) {
	if g := FilterFindings(querySampleFindings(), FindingFilter{}); len(g) != 3 {
		t.Fatalf("zero filter should match all, got %d", len(g))
	}
}

func TestGroupByOWASPAndHost(t *testing.T) {
	byO := GroupByOWASP(querySampleFindings())
	if len(byO["A03:2021 Injection"]) != 2 {
		t.Errorf("owasp grouping wrong: %+v", byO)
	}
	byH := GroupByHost(querySampleFindings())
	if len(byH["a.test"]) != 2 || len(byH["b.test"]) != 1 {
		t.Errorf("host grouping wrong: %+v", byH)
	}
}

func TestPaginate(t *testing.T) {
	fs := querySampleFindings()
	if g := Paginate(fs, 1, 2); len(g) != 2 || g[0].Title != "SQLi" {
		t.Errorf("page 1 wrong: %+v", g)
	}
	if g := Paginate(fs, 2, 2); len(g) != 1 || g[0].Title != "Open redirect" {
		t.Errorf("page 2 wrong: %+v", g)
	}
	if g := Paginate(fs, 3, 2); len(g) != 0 {
		t.Errorf("out-of-range page should be empty, got %+v", g)
	}
	if g := Paginate(fs, 1, 0); len(g) != 3 {
		t.Errorf("size 0 should return all")
	}
	if PageCount(3, 2) != 2 || PageCount(0, 2) != 0 {
		t.Errorf("page count wrong")
	}
}

func TestHostOfNonURL(t *testing.T) {
	if h := hostOf("example.com:8080/x"); h != "example.com" {
		t.Errorf("hostOf non-url wrong: %q", h)
	}
}
