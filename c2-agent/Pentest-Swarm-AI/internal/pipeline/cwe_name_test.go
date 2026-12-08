package pipeline

import "testing"

func TestCWEName(t *testing.T) {
	cases := map[string]string{
		"CWE-89":   "SQL Injection",
		"cwe-79":   "Cross-site Scripting", // normalized spelling
		"78":       "OS Command Injection", // bare id
		"CWE 918":  "Server-Side Request Forgery (SSRF)",
		"CWE-502":  "Deserialization of Untrusted Data",
		"CWE-601":  "Open Redirect",
		"CWE-9999": "", // unknown
		"":         "", // empty
		"garbage":  "", // unparseable
	}
	for id, want := range cases {
		if got := CWEName(id); got != want {
			t.Errorf("CWEName(%q)=%q want %q", id, got, want)
		}
	}
}

// Every curated entry must be keyed by a canonical "CWE-<n>" id (so lookups via
// NormalizeCWE always hit) and carry a non-empty name.
func TestCWENamesTableIsCanonical(t *testing.T) {
	for id, name := range cweNames {
		if NormalizeCWE(id) != id {
			t.Errorf("table key %q is not canonical (NormalizeCWE=%q)", id, NormalizeCWE(id))
		}
		if name == "" {
			t.Errorf("CWE %q has an empty name", id)
		}
	}
	if len(cweNames) < 40 {
		t.Errorf("curated table has %d entries, expected at least 40 common web CWEs", len(cweNames))
	}
}
