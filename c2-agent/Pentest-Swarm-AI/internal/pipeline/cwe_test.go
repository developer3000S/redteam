package pipeline

import "testing"

func TestCWEID(t *testing.T) {
	cases := map[string]int{
		"CWE-89":    89,
		"cwe-89":    89,
		"89":        89,
		"CWE 89":    89,
		"CWE:89":    89,
		"cwe_89":    89,
		" CWE-22 ":  22,
		"":          0,
		"CWE-":      0,
		"not-a-cwe": 0,
		"CWE-89x":   0,
	}
	for in, want := range cases {
		if got := CWEID(in); got != want {
			t.Errorf("CWEID(%q)=%d want %d", in, got, want)
		}
	}
}

func TestNormalizeCWE(t *testing.T) {
	cases := map[string]string{
		"cwe-89":   "CWE-89",
		"89":       "CWE-89",
		"CWE 89":   "CWE-89",
		"CWE:502":  "CWE-502",
		"CWE-0022": "CWE-22", // leading zeros collapsed
		"":         "",
		"garbage":  "",
	}
	for in, want := range cases {
		if got := NormalizeCWE(in); got != want {
			t.Errorf("NormalizeCWE(%q)=%q want %q", in, got, want)
		}
	}
}

// NormalizeCWE output must satisfy the audit's CWE format regex and map through
// OWASPFromCWE — the whole reason to canonicalize.
func TestNormalizeCWEComposesWithTaxonomy(t *testing.T) {
	norm := NormalizeCWE("cwe 89")
	if !cweFmtRe.MatchString(norm) {
		t.Fatalf("normalized CWE %q should match audit format", norm)
	}
	if got := OWASPFromCWE(norm); got != "A03:2021 Injection" {
		t.Fatalf("OWASPFromCWE(%q)=%q want Injection", norm, got)
	}
}
