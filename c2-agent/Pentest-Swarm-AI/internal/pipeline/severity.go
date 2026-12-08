package pipeline

import (
	"sort"
	"strings"
)

// SeverityFromCVSS maps a CVSS v3.x base score to the standard NVD qualitative
// band. This keeps a finding's Severity consistent with its CVSSScore instead of
// trusting a model to label both — the source of a common honesty gap in reports.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0.0:
		return SeverityLow
	default:
		return SeverityInformational
	}
}

// Rank orders severities for sorting (higher = more severe); an unrecognized
// value ranks below Informational so it sorts last.
func (s Severity) Rank() int {
	switch s.Normalize() {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInformational:
		return 0
	default:
		return -1
	}
}

// Normalize folds common spellings (INFO, informational, none, case variants)
// onto the canonical Severity constants.
func (s Severity) Normalize() Severity {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "informational", "info", "none", "":
		return SeverityInformational
	default:
		return s
	}
}

// SortFindingsBySeverity sorts findings most-severe first, then by CVSS, then by
// title — a stable, deterministic ordering for report output.
func SortFindingsBySeverity(findings []ReportFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := findings[i].Severity.Rank(), findings[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if findings[i].CVSSScore != findings[j].CVSSScore {
			return findings[i].CVSSScore > findings[j].CVSSScore
		}
		return findings[i].Title < findings[j].Title
	})
}
