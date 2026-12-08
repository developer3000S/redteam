package pipeline

import "strings"

// MergeFindings combines two findings that describe the same weakness (they
// should share a Fingerprint()) into one. The result keeps the stronger finding
// as its base — higher CVSS, and on a tie a verified one (the same ordering
// DedupFindings uses) — then unions the evidence trails: AffectedComponents,
// Evidence and References are concatenated and de-duplicated, so no proof is
// lost when two runs (or two tools) land on the same issue. Severity, CVSS and
// the verified badge always reflect the stronger of the two inputs.
func MergeFindings(a, b ReportFinding) ReportFinding {
	primary, secondary := a, b
	if betterFinding(b, a) {
		primary, secondary = b, a
	}

	out := primary

	// Keep the stronger severity band regardless of which finding was primary.
	if secondary.Severity.Rank() > out.Severity.Rank() {
		out.Severity = secondary.Severity
	}
	// Primary already carries the >= CVSS (betterFinding orders by score), but
	// be explicit so the behavior holds even if that ever changes.
	if secondary.CVSSScore > out.CVSSScore {
		out.CVSSScore = secondary.CVSSScore
		out.CVSSVector = secondary.CVSSVector
	}
	// Preserve a verification proof from either side.
	if !out.Verified && secondary.Verified {
		out.Verified = true
		out.VerifiedBy = secondary.VerifiedBy
	}

	// Backfill descriptive fields the primary left empty.
	out.Description = firstNonEmpty(out.Description, secondary.Description)
	out.Remediation = firstNonEmpty(out.Remediation, secondary.Remediation)
	out.ProofOfConcept = firstNonEmpty(out.ProofOfConcept, secondary.ProofOfConcept)
	out.CVSSVector = firstNonEmpty(out.CVSSVector, secondary.CVSSVector)
	out.OWASP = firstNonEmpty(out.OWASP, secondary.OWASP)
	out.CWE = firstNonEmpty(out.CWE, secondary.CWE)
	out.ATTACK = firstNonEmpty(out.ATTACK, secondary.ATTACK)
	if out.Reproduce == nil {
		out.Reproduce = secondary.Reproduce
	}

	// Union the evidence trails (primary first), de-duplicated.
	out.AffectedComponents = dedupStrings(append(append([]string{}, primary.AffectedComponents...), secondary.AffectedComponents...))
	out.References = dedupStrings(append(append([]string{}, primary.References...), secondary.References...))
	out.Evidence = dedupEvidence(append(append([]Evidence{}, primary.Evidence...), secondary.Evidence...))

	return out
}

// DedupAndMerge groups findings by fingerprint and merges each group into a
// single finding with MergeFindings — unlike DedupFindings, which keeps only the
// single strongest instance and discards the rest, this preserves every group's
// combined evidence, components and references. Output order follows each
// group's first appearance.
func DedupAndMerge(findings []ReportFinding) []ReportFinding {
	idx := map[string]int{} // fingerprint -> index into out
	var out []ReportFinding
	for _, f := range findings {
		fp := f.Fingerprint()
		if i, ok := idx[fp]; ok {
			out[i] = MergeFindings(out[i], f)
			continue
		}
		idx[fp] = len(out)
		out = append(out, f)
	}
	return out
}

// firstNonEmpty returns the first argument that is not blank after trimming,
// else "".
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// dedupStrings returns the input with blank and duplicate entries removed,
// preserving first-seen order. Trimmed value is used for the equality check but
// the original (untrimmed) string is kept.
func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		key := strings.TrimSpace(s)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}

// dedupEvidence removes duplicate evidence entries (same type + content),
// preserving first-seen order.
func dedupEvidence(in []Evidence) []Evidence {
	seen := map[string]bool{}
	var out []Evidence
	for _, e := range in {
		key := e.Type + "\x1f" + e.Content
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}
