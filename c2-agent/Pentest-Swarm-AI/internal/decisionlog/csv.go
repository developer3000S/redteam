package decisionlog

import (
	"encoding/csv"
	"strconv"
	"strings"
	"time"
)

// decisionsCSVHeader is the fixed column order for DecisionsCSV.
var decisionsCSVHeader = []string{
	"id", "time", "agent", "hypothesis", "action", "why", "result", "tokens_used",
}

// DecisionsCSV renders decisions as a deterministic CSV document (RFC 4180
// quoting via encoding/csv) with a fixed header row. Rows follow the input
// order; times are formatted as RFC3339 (UTC). It is the explainability log in a
// spreadsheet-friendly form.
func DecisionsCSV(decisions []Decision) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	// A strings.Builder never fails, so the write errors are safely ignored.
	_ = w.Write(decisionsCSVHeader)
	for _, d := range decisions {
		ts := ""
		if !d.Time.IsZero() {
			ts = d.Time.UTC().Format(time.RFC3339)
		}
		_ = w.Write([]string{
			d.ID.String(),
			ts,
			d.Agent,
			d.Hypothesis,
			d.Action,
			d.Why,
			d.Result,
			strconv.Itoa(d.TokensUsed),
		})
	}
	w.Flush()
	return b.String()
}
