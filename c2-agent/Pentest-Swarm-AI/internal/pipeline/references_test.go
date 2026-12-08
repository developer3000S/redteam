package pipeline

import (
	"reflect"
	"testing"
)

func TestCleanReferences(t *testing.T) {
	in := []string{
		"https://cwe.mitre.org/data/definitions/89.html",
		"  https://owasp.org/Top10/A03_2021-Injection/  ", // trimmed
		"https://cwe.mitre.org/data/definitions/89.html",  // dup
		"",                 // blank
		"not a url",        // invalid
		"ftp://x.test/f",   // non-http scheme
		"https://",         // no host
		"javascript:alert", // no host
	}
	want := []string{
		"https://cwe.mitre.org/data/definitions/89.html",
		"https://owasp.org/Top10/A03_2021-Injection/",
	}
	got := CleanReferences(in)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("CleanReferences()=\n%#v\nwant\n%#v", got, want)
	}
}

func TestCleanReferencesEmpty(t *testing.T) {
	if got := CleanReferences(nil); got != nil {
		t.Errorf("nil input should yield nil, got %#v", got)
	}
	if got := CleanReferences([]string{"", "  "}); got != nil {
		t.Errorf("all-blank input should yield nil, got %#v", got)
	}
}

func TestCleanReferencesDoesNotMutateInput(t *testing.T) {
	in := []string{"https://b.test", "https://a.test", "bad"}
	_ = CleanReferences(in)
	if in[0] != "https://b.test" || in[2] != "bad" || len(in) != 3 {
		t.Errorf("input slice was mutated: %#v", in)
	}
}

func TestDedupReferencesAcross(t *testing.T) {
	findings := []ReportFinding{
		{References: []string{"https://b.test", "https://a.test", "bad", "https://a.test"}},
		{References: []string{"https://a.test", "https://c.test"}}, // a.test shared across findings
	}
	union := DedupReferencesAcross(findings)
	want := []string{"https://a.test", "https://b.test", "https://c.test"}
	if !reflect.DeepEqual(union, want) {
		t.Errorf("union=%#v want %#v", union, want)
	}
	// Each finding's own references were cleaned in place (dedup + invalid drop).
	if len(findings[0].References) != 2 { // b, a (bad dropped, a deduped)
		t.Errorf("finding 0 refs not cleaned: %#v", findings[0].References)
	}
	if len(findings[1].References) != 2 {
		t.Errorf("finding 1 refs changed unexpectedly: %#v", findings[1].References)
	}
}

func TestDedupReferencesAcrossEmpty(t *testing.T) {
	if union := DedupReferencesAcross(nil); union != nil {
		t.Errorf("nil findings should yield nil union, got %#v", union)
	}
}

func TestCleanFindingReferences(t *testing.T) {
	findings := []ReportFinding{
		{References: []string{"https://a.test", "https://a.test", "bad", ""}},
		{References: []string{"https://b.test"}},
	}
	removed := CleanFindingReferences(findings)
	if removed != 3 { // one dup, one invalid, one blank
		t.Fatalf("removed=%d want 3", removed)
	}
	if len(findings[0].References) != 1 || findings[0].References[0] != "https://a.test" {
		t.Errorf("finding 0 refs not cleaned: %#v", findings[0].References)
	}
	if len(findings[1].References) != 1 {
		t.Errorf("finding 1 refs changed unexpectedly: %#v", findings[1].References)
	}
}
