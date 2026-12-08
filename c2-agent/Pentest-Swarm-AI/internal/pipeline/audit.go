package pipeline

import (
	"fmt"
	"math"
	"regexp"
)

// Field-population audit (UI-0.5): before a report leans on a field, confirm it
// is actually set and internally consistent. The engine populates ReportFinding
// from several paths; this catches the ones that leave a field empty or
// contradictory, so the report never silently drops the honesty signals
// (verified/verified_by) or mislabels severity.

var (
	cweFmtRe    = regexp.MustCompile(`^CWE-\d+$`)
	attackFmtRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?\b`)
)

// AuditFinding returns a list of field-population / consistency issues for one
// finding (empty = clean).
func AuditFinding(f ReportFinding) []string {
	var issues []string
	if f.Title == "" {
		issues = append(issues, "title is empty")
	}
	if f.Severity.Rank() < 0 {
		issues = append(issues, fmt.Sprintf("severity %q is not a recognized level", f.Severity))
	}
	// CVSS score and severity band should agree (within reason).
	if f.CVSSScore > 0 {
		if band := SeverityFromCVSS(f.CVSSScore); band != f.Severity.Normalize() {
			issues = append(issues, fmt.Sprintf("severity %q disagrees with CVSS %.1f (band %q)", f.Severity, f.CVSSScore, band))
		}
	}
	if f.CVSSScore < 0 || f.CVSSScore > 10 || math.IsNaN(f.CVSSScore) {
		issues = append(issues, fmt.Sprintf("cvss_score %.2f is out of range", f.CVSSScore))
	}
	// Verified must carry its receipt — the whole point of the verified badge.
	if f.Verified && f.VerifiedBy == "" {
		issues = append(issues, "verified is true but verified_by (the proof receipt) is empty")
	}
	for _, vi := range ValidateCVSSVector(f.CVSSVector) {
		issues = append(issues, "cvss_vector: "+vi)
	}
	if f.CWE != "" && !cweFmtRe.MatchString(f.CWE) {
		issues = append(issues, fmt.Sprintf("cwe %q is malformed (want CWE-<n>)", f.CWE))
	}
	if f.ATTACK != "" && !attackFmtRe.MatchString(f.ATTACK) {
		issues = append(issues, fmt.Sprintf("attack %q is malformed (want 'T#### Name')", f.ATTACK))
	}
	if len(f.Evidence) == 0 {
		issues = append(issues, "no evidence attached")
	}
	return issues
}

// FindingAudit pairs a finding's ID with any issues found.
type FindingAudit struct {
	ID     string
	Title  string
	Issues []string
}

// AuditFindings audits a batch, returning only the findings that have issues.
func AuditFindings(findings []ReportFinding) []FindingAudit {
	var out []FindingAudit
	for _, f := range findings {
		if issues := AuditFinding(f); len(issues) > 0 {
			out = append(out, FindingAudit{ID: f.ID.String(), Title: f.Title, Issues: issues})
		}
	}
	return out
}
