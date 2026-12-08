package pipeline

import (
	"net/url"
	"sort"
	"strings"
)

// FindingFilter is a declarative filter over findings — the shape a findings API
// endpoint exposes as query params. A zero-value filter matches everything.
type FindingFilter struct {
	MinSeverity  Severity // floor by qualitative severity (empty = no floor)
	VerifiedOnly bool     // only proven findings
	CWE          string   // exact CWE (any spelling, normalized)
	OWASP        string   // substring of the OWASP category (e.g. "A03")
	Host         string   // an affected host
}

// FilterFindings returns the findings matching every set field of the filter,
// preserving input order. It does not mutate the input.
func FilterFindings(findings []ReportFinding, f FindingFilter) []ReportFinding {
	floor := f.MinSeverity.Rank()
	wantCWE := NormalizeCWE(f.CWE)
	wantOWASP := strings.ToLower(strings.TrimSpace(f.OWASP))
	wantHost := strings.ToLower(strings.TrimSpace(f.Host))

	out := make([]ReportFinding, 0, len(findings))
	for _, fn := range findings {
		if f.MinSeverity != "" && fn.Severity.Rank() < floor {
			continue
		}
		if f.VerifiedOnly && !fn.Verified {
			continue
		}
		if wantCWE != "" && NormalizeCWE(fn.CWE) != wantCWE {
			continue
		}
		if wantOWASP != "" && !strings.Contains(strings.ToLower(fn.OWASP), wantOWASP) {
			continue
		}
		if wantHost != "" && !hasHost(fn, wantHost) {
			continue
		}
		out = append(out, fn)
	}
	return out
}

// GroupByOWASP groups findings by their OWASP category; findings with no OWASP
// label land under "Unmapped".
func GroupByOWASP(findings []ReportFinding) map[string][]ReportFinding {
	out := map[string][]ReportFinding{}
	for _, f := range findings {
		key := f.OWASP
		if strings.TrimSpace(key) == "" {
			key = "Unmapped"
		}
		out[key] = append(out[key], f)
	}
	return out
}

// GroupByHost groups findings by the host of their affected components; a
// finding with multiple hosts appears under each, and one with none lands under
// "(none)".
func GroupByHost(findings []ReportFinding) map[string][]ReportFinding {
	out := map[string][]ReportFinding{}
	for _, f := range findings {
		hosts := hostsOf(f)
		if len(hosts) == 0 {
			out["(none)"] = append(out["(none)"], f)
			continue
		}
		for _, h := range hosts {
			out[h] = append(out[h], f)
		}
	}
	return out
}

// Paginate returns the page-th page (1-based) of the given size. Out-of-range
// pages return an empty slice; size <= 0 returns all findings.
func Paginate(findings []ReportFinding, page, size int) []ReportFinding {
	if size <= 0 {
		return findings
	}
	if page < 1 {
		page = 1
	}
	start := (page - 1) * size
	if start >= len(findings) {
		return []ReportFinding{}
	}
	end := start + size
	if end > len(findings) {
		end = len(findings)
	}
	return findings[start:end]
}

// PageCount is the number of pages of the given size for n items.
func PageCount(n, size int) int {
	if size <= 0 || n <= 0 {
		return 0
	}
	return (n + size - 1) / size
}

func hasHost(f ReportFinding, host string) bool {
	for _, h := range hostsOf(f) {
		if h == host {
			return true
		}
	}
	return false
}

// hostsOf returns the lowercased, de-duplicated hosts referenced by a finding's
// affected components (parsing URLs; falling back to the raw value).
func hostsOf(f ReportFinding) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range f.AffectedComponents {
		h := hostOf(c)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

func hostOf(component string) string {
	c := strings.TrimSpace(component)
	if c == "" {
		return ""
	}
	if u, err := url.Parse(c); err == nil && u.Host != "" {
		return strings.ToLower(u.Hostname())
	}
	// Not a URL: if it looks like host[:port][/path], take the first segment.
	c = strings.ToLower(c)
	c = strings.TrimPrefix(c, "//")
	if i := strings.IndexAny(c, "/"); i >= 0 {
		c = c[:i]
	}
	if i := strings.IndexByte(c, ':'); i >= 0 {
		c = c[:i]
	}
	return c
}
