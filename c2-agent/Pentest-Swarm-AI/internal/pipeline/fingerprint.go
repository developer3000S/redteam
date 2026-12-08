package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// Fingerprint returns a stable identity for a finding: the same weakness on the
// same endpoint produces the same fingerprint across re-runs, even though each
// run assigns a fresh random ID. This is what lets a weakness have a *lifecycle*
// (open -> closed) and lets re-runs update it instead of piling up duplicates.
//
// The identity is (weakness class) + (normalized affected endpoints with their
// parameter *names* but not values), so a SQLi on /search?q= is the same
// weakness whether q=1 or q=' OR 1=1, but a different weakness from a SQLi on
// /login.
func (f ReportFinding) Fingerprint() string {
	canonical := weaknessClass(f) + "\x1f" + normalizedComponents(f.AffectedComponents)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])[:16]
}

// weaknessClass is the most stable label available for the finding's category:
// CWE first (most precise + taxonomy-stable), then OWASP, then a normalized
// title as a last resort.
func weaknessClass(f ReportFinding) string {
	switch {
	case strings.TrimSpace(f.CWE) != "":
		return "cwe:" + normalizeToken(f.CWE)
	case strings.TrimSpace(f.OWASP) != "":
		return "owasp:" + normalizeToken(f.OWASP)
	default:
		return "title:" + normalizeToken(f.Title)
	}
}

// normalizedComponents canonicalizes and sorts the affected endpoints so order
// and volatile query values don't change the fingerprint.
func normalizedComponents(components []string) string {
	norm := make([]string, 0, len(components))
	seen := map[string]bool{}
	for _, c := range components {
		n := normalizeEndpoint(c)
		if n != "" && !seen[n] {
			seen[n] = true
			norm = append(norm, n)
		}
	}
	sort.Strings(norm)
	return strings.Join(norm, ",")
}

// normalizeEndpoint reduces a URL to host + path + sorted query-parameter NAMES
// (values dropped), lowercased. Non-URL strings are lowercased/trimmed as-is.
func normalizeEndpoint(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return strings.ToLower(s)
	}
	keys := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		keys = append(keys, strings.ToLower(k))
	}
	sort.Strings(keys)
	base := strings.ToLower(u.Host + strings.TrimRight(u.Path, "/"))
	if len(keys) > 0 {
		return base + "?" + strings.Join(keys, "&")
	}
	return base
}

func normalizeToken(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// DedupFindings collapses findings that share a fingerprint, keeping the single
// strongest instance of each (highest CVSS, then a verified one over an
// unverified one), and returns the deduped slice alongside per-fingerprint
// occurrence counts. Input order is otherwise preserved by first appearance.
func DedupFindings(findings []ReportFinding) (out []ReportFinding, counts map[string]int) {
	counts = map[string]int{}
	bestIdx := map[string]int{} // fingerprint -> index into out
	for _, f := range findings {
		fp := f.Fingerprint()
		counts[fp]++
		if idx, ok := bestIdx[fp]; ok {
			if betterFinding(f, out[idx]) {
				out[idx] = f
			}
			continue
		}
		bestIdx[fp] = len(out)
		out = append(out, f)
	}
	return out, counts
}

// betterFinding reports whether a should replace b as the representative
// instance of a weakness: higher CVSS wins; on a tie a verified finding wins.
func betterFinding(a, b ReportFinding) bool {
	if a.CVSSScore != b.CVSSScore {
		return a.CVSSScore > b.CVSSScore
	}
	return a.Verified && !b.Verified
}
