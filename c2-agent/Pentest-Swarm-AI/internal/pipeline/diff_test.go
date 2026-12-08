package pipeline

import (
	"testing"

	"github.com/google/uuid"
)

// mkFinding builds a finding with a stable fingerprint (driven by CWE + one
// component) but a fresh random ID, mimicking how re-runs assign new IDs.
func mkFinding(cwe, component string) ReportFinding {
	return ReportFinding{
		ID:                 uuid.New(),
		Title:              cwe + " on " + component,
		CWE:                cwe,
		AffectedComponents: []string{component},
	}
}

func TestDiffFindings(t *testing.T) {
	prev := []ReportFinding{
		mkFinding("CWE-89", "https://x/a"), // persists
		mkFinding("CWE-79", "https://x/b"), // fixed
	}
	cur := []ReportFinding{
		mkFinding("CWE-89", "https://x/a"), // same fingerprint as prev[0] -> persisted
		mkFinding("CWE-78", "https://x/c"), // new -> added
	}

	d := DiffFindings(prev, cur)

	if len(d.Added) != 1 || d.Added[0].CWE != "CWE-78" {
		t.Errorf("Added=%+v want one CWE-78", d.Added)
	}
	if len(d.Fixed) != 1 || d.Fixed[0].CWE != "CWE-79" {
		t.Errorf("Fixed=%+v want one CWE-79", d.Fixed)
	}
	if len(d.Persisted) != 1 || d.Persisted[0].CWE != "CWE-89" {
		t.Errorf("Persisted=%+v want one CWE-89", d.Persisted)
	}
	// Persisted must carry the CURRENT instance (latest ID), not previous.
	if d.Persisted[0].ID != cur[0].ID {
		t.Errorf("Persisted should keep the current instance; got ID %s want %s", d.Persisted[0].ID, cur[0].ID)
	}
	// Fixed must carry the PREVIOUS instance.
	if d.Fixed[0].ID != prev[1].ID {
		t.Errorf("Fixed should keep the previous instance; got ID %s want %s", d.Fixed[0].ID, prev[1].ID)
	}
}

func TestDiffIdenticalIsAllPersisted(t *testing.T) {
	set := []ReportFinding{
		mkFinding("CWE-89", "https://x/a"),
		mkFinding("CWE-79", "https://x/b"),
	}
	d := DiffFindings(set, set)
	if len(d.Added) != 0 || len(d.Fixed) != 0 {
		t.Errorf("identical sets: Added=%d Fixed=%d want 0/0", len(d.Added), len(d.Fixed))
	}
	if len(d.Persisted) != 2 {
		t.Errorf("identical sets: Persisted=%d want 2", len(d.Persisted))
	}
}

func TestDiffEmptyPrevious(t *testing.T) {
	cur := []ReportFinding{mkFinding("CWE-89", "https://x/a")}
	d := DiffFindings(nil, cur)
	if len(d.Added) != 1 || len(d.Fixed) != 0 || len(d.Persisted) != 0 {
		t.Errorf("empty previous: Added=%d Fixed=%d Persisted=%d want 1/0/0", len(d.Added), len(d.Fixed), len(d.Persisted))
	}
}

func TestDiffEmptyCurrentIsAllFixed(t *testing.T) {
	prev := []ReportFinding{mkFinding("CWE-89", "https://x/a")}
	d := DiffFindings(prev, nil)
	if len(d.Fixed) != 1 || len(d.Added) != 0 || len(d.Persisted) != 0 {
		t.Errorf("empty current: Fixed=%d Added=%d Persisted=%d want 1/0/0", len(d.Fixed), len(d.Added), len(d.Persisted))
	}
}

// Duplicate fingerprints on one side collapse to a single entry.
func TestDiffCollapsesDuplicates(t *testing.T) {
	cur := []ReportFinding{
		mkFinding("CWE-89", "https://x/a"),
		mkFinding("CWE-89", "https://x/a"), // same fingerprint
	}
	d := DiffFindings(nil, cur)
	if len(d.Added) != 1 {
		t.Errorf("duplicate fingerprints should collapse; Added=%d want 1", len(d.Added))
	}
}
