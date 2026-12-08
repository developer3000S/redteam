package pipeline

// EnforceSeverityConsistency rewrites each finding's Severity to the band
// implied by its CVSSScore whenever the two disagree, and returns how many
// findings it changed. It only acts on findings with a positive CVSSScore (a
// score of 0 carries no band signal), so a finding scored purely qualitatively
// is left untouched. This is the write counterpart to the audit check in
// AuditFinding, which only reports the disagreement.
func EnforceSeverityConsistency(findings []ReportFinding) int {
	changed := 0
	for i := range findings {
		if findings[i].CVSSScore <= 0 {
			continue
		}
		band := SeverityFromCVSS(findings[i].CVSSScore)
		if findings[i].Severity.Normalize() != band {
			findings[i].Severity = band
			changed++
		}
	}
	return changed
}
