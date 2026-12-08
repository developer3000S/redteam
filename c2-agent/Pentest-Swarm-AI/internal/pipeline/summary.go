package pipeline

import (
	"fmt"
	"strings"
)

// FindingsSummary is an aggregate view of a report's findings: how they break
// down by severity band and OWASP category, and how many carry an external
// verification proof. It is a pure count over a slice — useful for a report
// header, a dashboard tile, or an API coverage endpoint.
type FindingsSummary struct {
	Total int `json:"total"`
	// BySeverity counts findings per canonical severity band. An unrecognized
	// severity is folded through Normalize, so keys are always canonical.
	BySeverity map[Severity]int `json:"by_severity"`
	// ByOWASP counts findings per OWASP label. Findings with an empty OWASP
	// field are counted under the "unmapped" key so the totals reconcile.
	ByOWASP map[string]int `json:"by_owasp"`
	// Verified + Unverified always sum to Total.
	Verified   int `json:"verified"`
	Unverified int `json:"unverified"`
}

// owaspUnmapped is the ByOWASP key for findings without an OWASP label.
const owaspUnmapped = "unmapped"

// SummarizeFindings tallies a batch of findings by severity band, OWASP
// category and verification status. The returned maps are always non-nil (empty
// for an empty input). BySeverity + ByOWASP totals, and Verified+Unverified,
// each reconcile to Total.
func SummarizeFindings(findings []ReportFinding) FindingsSummary {
	s := FindingsSummary{
		Total:      len(findings),
		BySeverity: map[Severity]int{},
		ByOWASP:    map[string]int{},
	}
	for _, f := range findings {
		s.BySeverity[f.Severity.Normalize()]++
		if f.OWASP == "" {
			s.ByOWASP[owaspUnmapped]++
		} else {
			s.ByOWASP[f.OWASP]++
		}
		if f.Verified {
			s.Verified++
		} else {
			s.Unverified++
		}
	}
	return s
}

// severityOrder is the fixed, most-severe-first ordering used for deterministic
// rendering (maps have no stable iteration order).
var severityOrder = []Severity{
	SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInformational,
}

// Markdown renders the summary as a deterministic GitHub-flavored Markdown
// severity table followed by a totals/verified line. Severity rows always appear
// in most-severe-first order (zero counts included) so the table shape is stable
// across reports.
func (s FindingsSummary) Markdown() string {
	var b strings.Builder
	b.WriteString("| Severity | Count |\n")
	b.WriteString("| --- | ---: |\n")
	for _, sev := range severityOrder {
		fmt.Fprintf(&b, "| %s | %d |\n", titleCase(string(sev)), s.BySeverity[sev])
	}
	fmt.Fprintf(&b, "| **Total** | **%d** |\n", s.Total)
	fmt.Fprintf(&b, "\nVerified: %d of %d\n", s.Verified, s.Total)
	return b.String()
}

// titleCase upper-cases the first rune of a lowercase severity constant for
// display ("critical" -> "Critical").
func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
