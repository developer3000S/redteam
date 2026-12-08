package pipeline

// FindingsTrend summarizes how a target's findings changed between two scans —
// the data a history/lifecycle view (open->closed over time) renders.
type FindingsTrend struct {
	Added       int `json:"added"`        // present now, absent before
	Fixed       int `json:"fixed"`        // present before, gone now
	Persisted   int `json:"persisted"`    // present in both (by fingerprint)
	NewCritical int `json:"new_critical"` // of the Added, how many are critical
	NewHigh     int `json:"new_high"`     // of the Added, how many are high
	PrevTotal   int `json:"prev_total"`
	CurrTotal   int `json:"curr_total"`
	NetChange   int `json:"net_change"` // curr - prev
}

// TrendBetween computes the lifecycle trend from a previous to a current scan,
// matching findings by stable fingerprint (via DiffFindings).
func TrendBetween(previous, current []ReportFinding) FindingsTrend {
	d := DiffFindings(previous, current)
	t := FindingsTrend{
		Added:     len(d.Added),
		Fixed:     len(d.Fixed),
		Persisted: len(d.Persisted),
		PrevTotal: len(previous),
		CurrTotal: len(current),
		NetChange: len(current) - len(previous),
	}
	for _, f := range d.Added {
		switch f.Severity.Normalize() {
		case SeverityCritical:
			t.NewCritical++
		case SeverityHigh:
			t.NewHigh++
		}
	}
	return t
}
