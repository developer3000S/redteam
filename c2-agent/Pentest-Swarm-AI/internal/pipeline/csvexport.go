package pipeline

import (
	"encoding/csv"
	"strconv"
	"strings"
)

// csvHeader is the fixed column order for FindingsCSV output.
var csvHeader = []string{
	"id", "title", "severity", "cvss_score", "cwe", "cwe_name",
	"owasp", "attack", "verified", "affected_components", "references",
}

// FindingsCSV renders findings as a deterministic CSV document (RFC 4180
// quoting via encoding/csv) with a fixed header row. Rows follow the input
// order — the caller decides sorting (e.g. SortFindingsBySeverity first) — and
// the caller's slice is not modified. Multi-valued columns (components,
// references) are joined with "; ". The cwe_name column is filled from CWEName,
// composing with the curated CWE table.
func FindingsCSV(findings []ReportFinding) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	// encoding/csv only errors when the underlying writer errors; a
	// strings.Builder never does, so the returned errors are safely ignored.
	_ = w.Write(csvHeader)
	for _, f := range findings {
		cvss := strconv.FormatFloat(f.CVSSScore, 'f', 1, 64)
		_ = w.Write([]string{
			f.ID.String(),
			f.Title,
			string(f.Severity.Normalize()),
			cvss,
			f.CWE,
			CWEName(f.CWE),
			f.OWASP,
			f.ATTACK,
			strconv.FormatBool(f.Verified),
			strings.Join(nonBlank(f.AffectedComponents), "; "),
			strings.Join(nonBlank(f.References), "; "),
		})
	}
	w.Flush()
	return b.String()
}
