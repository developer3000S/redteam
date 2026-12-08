package pipeline

// SplitByVerification partitions findings into a proven lane (Verified, backed
// by an external oracle receipt) and a potential lane (everything else), the
// same "Proven vs Potential" split the product reports in. The partition is
// stable: the relative order of the input is preserved within each lane, so a
// slice already sorted by severity (e.g. via SortFindingsBySeverity) stays
// severity-ordered in both lanes. The caller's slice is not modified.
func SplitByVerification(findings []ReportFinding) (proven, potential []ReportFinding) {
	for _, f := range findings {
		if f.Verified {
			proven = append(proven, f)
		} else {
			potential = append(potential, f)
		}
	}
	return proven, potential
}
