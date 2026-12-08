package bugbounty

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestFormatForHackerOneTitleAndSeverity(t *testing.T) {
	tests := []struct {
		name         string
		severity     pipeline.Severity
		wantSeverity string
	}{
		{"critical", pipeline.SeverityCritical, "critical"},
		{"high", pipeline.SeverityHigh, "high"},
		{"medium", pipeline.SeverityMedium, "medium"},
		{"low", pipeline.SeverityLow, "low"},
		{"informational maps to none", pipeline.SeverityInformational, "none"},
		{"unknown maps to none", pipeline.Severity("bogus"), "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := pipeline.ClassifiedFinding{
				Title:    "SQL Injection",
				Target:   "https://acme.com/login",
				Severity: tt.severity,
			}
			got := FormatForHackerOne(f)
			if want := "SQL Injection on https://acme.com/login"; got.Title != want {
				t.Errorf("Title = %q, want %q", got.Title, want)
			}
			if got.SeverityRating != tt.wantSeverity {
				t.Errorf("SeverityRating = %q, want %q", got.SeverityRating, tt.wantSeverity)
			}
			if got.RecommendedFix == "" {
				t.Error("RecommendedFix should not be empty")
			}
		})
	}
}

func TestFormatForHackerOneVulnInfo(t *testing.T) {
	f := pipeline.ClassifiedFinding{
		Title:       "SSRF",
		Description: "Server makes attacker-controlled requests.",
		CVEIDs:      []string{"CVE-2024-1234", "CVE-2024-5678"},
		CVSSScore:   9.1,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L",
		Severity:    pipeline.SeverityCritical,
	}
	info := FormatForHackerOne(f).VulnerabilityInformation

	wantSubstrings := []string{
		"## Summary",
		"Server makes attacker-controlled requests.",
		"## CVE References",
		"- CVE-2024-1234",
		"- CVE-2024-5678",
		"## CVSS Score",
		"9.1 (critical)",
		// %#q renders the vector backquoted.
		"Vector: `CVSS:3.1/AV:N/AC:L`",
	}
	for _, sub := range wantSubstrings {
		if !strings.Contains(info, sub) {
			t.Errorf("VulnerabilityInformation missing %q\n---\n%s", sub, info)
		}
	}
}

func TestFormatForHackerOneVulnInfoOmitsEmptyOptionalSections(t *testing.T) {
	f := pipeline.ClassifiedFinding{
		Title:       "Open redirect",
		Description: "Redirects to attacker URL.",
		Severity:    pipeline.SeverityLow,
		// No CVEs, no CVSS vector.
	}
	info := FormatForHackerOne(f).VulnerabilityInformation
	if strings.Contains(info, "## CVE References") {
		t.Errorf("CVE section should be omitted when there are no CVEs:\n%s", info)
	}
	if strings.Contains(info, "Vector:") {
		t.Errorf("Vector line should be omitted when CVSSVector is empty:\n%s", info)
	}
	if !strings.Contains(info, "## CVSS Score") {
		t.Errorf("CVSS score section should always be present:\n%s", info)
	}
}

func TestFormatForHackerOnePoC(t *testing.T) {
	t.Run("with evidence", func(t *testing.T) {
		f := pipeline.ClassifiedFinding{
			Title: "RCE",
			Evidence: []pipeline.Evidence{
				{Description: "Send crafted payload", Content: "curl http://acme.com -d 'x'"},
				{Content: "server returns 500"},
			},
		}
		poc := FormatForHackerOne(f).ProofOfConcept
		for _, sub := range []string{
			"## Steps to Reproduce",
			"### Step 1",
			"Send crafted payload",
			"curl http://acme.com -d 'x'",
			"### Step 2",
			"server returns 500",
		} {
			if !strings.Contains(poc, sub) {
				t.Errorf("PoC missing %q\n---\n%s", sub, poc)
			}
		}
	})

	t.Run("without evidence falls back to a note", func(t *testing.T) {
		poc := FormatForHackerOne(pipeline.ClassifiedFinding{Title: "X"}).ProofOfConcept
		if !strings.Contains(poc, "See attached evidence in the full report.") {
			t.Errorf("expected fallback note, got:\n%s", poc)
		}
		if strings.Contains(poc, "### Step 1") {
			t.Errorf("no steps expected without evidence:\n%s", poc)
		}
	})
}

func TestFormatForHackerOneImpact(t *testing.T) {
	tests := []struct {
		severity pipeline.Severity
		wantSub  string
	}{
		{pipeline.SeverityCritical, "fully compromise"},
		{pipeline.SeverityHigh, "significant data exposure"},
		{pipeline.SeverityMedium, "under certain conditions"},
		{pipeline.SeverityLow, "limited direct impact"},
	}
	for _, tt := range tests {
		got := FormatForHackerOne(pipeline.ClassifiedFinding{Severity: tt.severity}).Impact
		if !strings.Contains(got, tt.wantSub) {
			t.Errorf("severity %q impact = %q, want substring %q", tt.severity, got, tt.wantSub)
		}
	}
}
