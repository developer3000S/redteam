package pipeline

// FindingsDiff is the result of comparing two runs' findings by Fingerprint():
// which weaknesses are new, which were fixed (gone since last run), and which
// persist. This is the core of a weakness lifecycle (open -> closed): a re-run
// can mark fixed findings closed and surface regressions instead of piling up
// duplicates. The Current instance is kept for Persisted entries (it carries the
// latest evidence); the Previous instance is kept for Fixed entries (the current
// run has nothing to show for them).
type FindingsDiff struct {
	Added     []ReportFinding `json:"added"`     // in current, not in previous (new weaknesses)
	Fixed     []ReportFinding `json:"fixed"`     // in previous, gone from current (closed)
	Persisted []ReportFinding `json:"persisted"` // present in both (still open) — current instance
}

// DiffFindings compares a previous run against the current one by fingerprint.
// Added holds findings whose fingerprint is new this run; Fixed holds findings
// whose fingerprint disappeared; Persisted holds the current instance of every
// finding seen in both. Order follows first appearance in the respective input
// slice. A finding appearing multiple times under one fingerprint is collapsed
// to its first occurrence per side.
func DiffFindings(previous, current []ReportFinding) FindingsDiff {
	prevIdx := indexByFingerprint(previous)
	curIdx := indexByFingerprint(current)

	var diff FindingsDiff

	// Walk current for Added / Persisted (first occurrence per fingerprint).
	emittedCur := map[string]bool{}
	for _, f := range current {
		fp := f.Fingerprint()
		if emittedCur[fp] {
			continue
		}
		emittedCur[fp] = true
		if _, inPrev := prevIdx[fp]; inPrev {
			diff.Persisted = append(diff.Persisted, f)
		} else {
			diff.Added = append(diff.Added, f)
		}
	}

	// Walk previous for Fixed (first occurrence per fingerprint).
	emittedPrev := map[string]bool{}
	for _, f := range previous {
		fp := f.Fingerprint()
		if emittedPrev[fp] {
			continue
		}
		emittedPrev[fp] = true
		if _, inCur := curIdx[fp]; !inCur {
			diff.Fixed = append(diff.Fixed, f)
		}
	}

	return diff
}

// indexByFingerprint maps each fingerprint present in the slice to the string ID
// of its first occurrence (value is unused for membership, but handy for debug).
func indexByFingerprint(findings []ReportFinding) map[string]string {
	idx := make(map[string]string, len(findings))
	for _, f := range findings {
		fp := f.Fingerprint()
		if _, ok := idx[fp]; !ok {
			idx[fp] = f.ID.String()
		}
	}
	return idx
}
