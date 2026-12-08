package pipeline

import "testing"

func TestFingerprintStableAcrossParamValues(t *testing.T) {
	a := ReportFinding{CWE: "CWE-89", AffectedComponents: []string{"https://x.test/search?q=1"}}
	b := ReportFinding{CWE: "CWE-89", AffectedComponents: []string{"https://x.test/search?q=' OR 1=1--"}}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("same weakness/endpoint with different param VALUES should share a fingerprint")
	}
}

func TestFingerprintDiffersByEndpoint(t *testing.T) {
	a := ReportFinding{CWE: "CWE-89", AffectedComponents: []string{"https://x.test/search?q=1"}}
	b := ReportFinding{CWE: "CWE-89", AffectedComponents: []string{"https://x.test/login?q=1"}}
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("different endpoints must have different fingerprints")
	}
}

func TestFingerprintDiffersByWeaknessClass(t *testing.T) {
	a := ReportFinding{CWE: "CWE-89", AffectedComponents: []string{"https://x.test/s"}}
	b := ReportFinding{CWE: "CWE-79", AffectedComponents: []string{"https://x.test/s"}}
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("different CWE classes must differ")
	}
}

func TestFingerprintIgnoresComponentOrder(t *testing.T) {
	a := ReportFinding{CWE: "CWE-89", AffectedComponents: []string{"https://x.test/a", "https://x.test/b"}}
	b := ReportFinding{CWE: "CWE-89", AffectedComponents: []string{"https://x.test/b", "https://x.test/a"}}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("component order must not affect the fingerprint")
	}
}

func TestFingerprintFallsBackToTitle(t *testing.T) {
	a := ReportFinding{Title: "Open redirect on /go", AffectedComponents: []string{"https://x.test/go"}}
	b := ReportFinding{Title: "open   redirect ON /go", AffectedComponents: []string{"https://x.test/go"}}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("title normalization (case/whitespace) should converge")
	}
}

func TestDedupKeepsStrongestAndCounts(t *testing.T) {
	findings := []ReportFinding{
		{CWE: "CWE-89", CVSSScore: 7.5, AffectedComponents: []string{"https://x.test/s?q=1"}},
		{CWE: "CWE-89", CVSSScore: 9.8, Verified: true, AffectedComponents: []string{"https://x.test/s?q=2"}}, // stronger, same weakness
		{CWE: "CWE-79", CVSSScore: 6.1, AffectedComponents: []string{"https://x.test/p"}},
	}
	out, counts := DedupFindings(findings)
	if len(out) != 2 {
		t.Fatalf("expected 2 deduped findings, got %d", len(out))
	}
	fp := findings[0].Fingerprint()
	if counts[fp] != 2 {
		t.Errorf("expected 2 occurrences of the SQLi weakness, got %d", counts[fp])
	}
	// The kept SQLi instance must be the stronger (9.8, verified) one.
	for _, f := range out {
		if f.CWE == "CWE-89" && (f.CVSSScore != 9.8 || !f.Verified) {
			t.Errorf("dedup should keep the strongest instance, kept %+v", f)
		}
	}
}
