package pipeline

import "testing"

func TestBaseScoreKnownVectors(t *testing.T) {
	// Values computed with the official CVSS v3.1 formula and cross-checked
	// against the FIRST.org calculator.
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, // max, scope unchanged
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": 5.3,
		"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N": 2.9, // official score (not 3.9)
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9, // scope changed
		// A fully-no-impact vector scores 0.0.
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
		// CVSS:3.0 prefix is accepted too.
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
	}
	for vec, want := range cases {
		got, ok := BaseScore(vec)
		if !ok {
			t.Errorf("BaseScore(%q) returned ok=false, want valid", vec)
			continue
		}
		if got != want {
			t.Errorf("BaseScore(%q)=%.1f want %.1f", vec, got, want)
		}
	}
}

func TestBaseScoreInvalid(t *testing.T) {
	for _, vec := range []string{
		"",                                    // empty
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // missing prefix
		"CVSS:3.1/AV:N/AC:L",                  // missing required metrics
		"CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // invalid value
	} {
		if score, ok := BaseScore(vec); ok {
			t.Errorf("BaseScore(%q) should be invalid, got (%.1f, true)", vec, score)
		}
	}
}

// BaseScore should agree with the severity band the rest of the pipeline uses.
func TestBaseScoreComposesWithSeverity(t *testing.T) {
	score, ok := BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if !ok {
		t.Fatal("expected valid")
	}
	if band := SeverityFromCVSS(score); band != SeverityCritical {
		t.Errorf("score %.1f should band to critical, got %q", score, band)
	}
}
