package pipeline

import (
	"fmt"
	"sort"
	"strings"
)

// StatsLine renders a FindingsSummary as one compact, deterministic line for a
// log, a CI annotation, or a Slack message, e.g.:
//
//	12 findings: 3 critical, 5 high, 4 medium · 7 verified · top OWASP: A03:2021 Injection
//
// Only non-zero severity bands are listed (most-severe-first). The verified
// count is always shown. The "top OWASP" clause names the mapped OWASP category
// with the most findings (ties broken alphabetically for determinism) and is
// omitted when no finding carries an OWASP label.
func (s FindingsSummary) StatsLine() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d findings", s.Total)

	var bands []string
	for _, sev := range severityOrder {
		if c := s.BySeverity[sev]; c > 0 {
			bands = append(bands, fmt.Sprintf("%d %s", c, string(sev)))
		}
	}
	if len(bands) > 0 {
		b.WriteString(": " + strings.Join(bands, ", "))
	}

	fmt.Fprintf(&b, " · %d verified", s.Verified)

	if top := topOWASP(s.ByOWASP); top != "" {
		b.WriteString(" · top OWASP: " + top)
	}

	return b.String()
}

// topOWASP returns the mapped OWASP category with the highest count, breaking
// ties alphabetically. The "unmapped" bucket and empty keys are ignored. Returns
// "" when no mapped category is present.
func topOWASP(byOWASP map[string]int) string {
	best := ""
	bestN := 0
	// Iterate over sorted keys so ties resolve deterministically.
	keys := make([]string, 0, len(byOWASP))
	for k := range byOWASP {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == owaspUnmapped || k == "" {
			continue
		}
		if byOWASP[k] > bestN {
			best = k
			bestN = byOWASP[k]
		}
	}
	return best
}
