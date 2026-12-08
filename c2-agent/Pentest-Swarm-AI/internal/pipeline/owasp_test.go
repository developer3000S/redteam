package pipeline

import "testing"

func TestOWASPFromCWE(t *testing.T) {
	cases := map[string]string{
		"CWE-89":   "A03:2021 Injection",
		"78":       "A03:2021 Injection", // bare form
		"CWE-918":  "A10:2021 Server-Side Request Forgery",
		"CWE-502":  "A08:2021 Software and Data Integrity Failures",
		"CWE-352":  "A01:2021 Broken Access Control",
		"CWE-9999": "", // unknown
		"":         "",
	}
	for cwe, want := range cases {
		if got := OWASPFromCWE(cwe); got != want {
			t.Errorf("OWASPFromCWE(%q)=%q want %q", cwe, got, want)
		}
	}
}

func TestBackfillOWASPDoesNotOverwrite(t *testing.T) {
	fs := []ReportFinding{
		{CWE: "CWE-89"}, // -> injection
		{CWE: "CWE-918", OWASP: "A custom label"}, // kept
		{CWE: "CWE-9999"},                         // no mapping
	}
	n := BackfillOWASP(fs)
	if n != 1 {
		t.Fatalf("expected 1 backfill, got %d", n)
	}
	if fs[0].OWASP != "A03:2021 Injection" {
		t.Errorf("CWE-89 should backfill to Injection, got %q", fs[0].OWASP)
	}
	if fs[1].OWASP != "A custom label" {
		t.Errorf("existing OWASP must not be overwritten, got %q", fs[1].OWASP)
	}
}
