package pipeline

import (
	"fmt"
	"regexp"
	"strings"
)

// ATT&CK technique helpers. A ReportFinding.ATTACK label is stored as
// "Tid Name" (e.g. "T1190 Exploit Public-Facing Application" or a sub-technique
// "T1059.001 PowerShell"). These validate and parse that shape so a report or a
// SARIF/API consumer can trust the field before leaning on it.

// attackIDRe matches a bare ATT&CK technique id: T#### with an optional
// .### sub-technique suffix.
var attackIDRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// ParseATTACK splits a stored ATT&CK label "Tid Name" into its technique id and
// human name. ok is false when the string is empty or the leading token is not a
// well-formed technique id. The id is upper-cased; the name is the remainder,
// trimmed. A label with only an id (no name) parses with an empty name and ok.
func ParseATTACK(s string) (id, name string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", false
	}
	fields := strings.Fields(s)
	cand := strings.ToUpper(fields[0])
	if !attackIDRe.MatchString(cand) {
		return "", "", false
	}
	name = strings.TrimSpace(strings.TrimPrefix(s, fields[0]))
	return cand, name, true
}

// ValidateATTACK returns the list of problems with an ATT&CK label (empty =
// valid). An empty label is treated as valid (the field is optional). A valid
// label is "T#### Name" or "T####.### Name" with a non-empty name.
func ValidateATTACK(s string) []string {
	v := strings.TrimSpace(s)
	if v == "" {
		return nil
	}
	id, name, ok := ParseATTACK(v)
	if !ok {
		return []string{fmt.Sprintf("attack %q is malformed (want 'T#### Name' or 'T####.### Name')", s)}
	}
	var issues []string
	if name == "" {
		issues = append(issues, fmt.Sprintf("attack %q is missing a technique name", s))
	}
	// A sub-technique id must carry its parent (handled by the regex already),
	// but guard the degenerate ".000" sub id which the ATT&CK catalog does not assign.
	if strings.HasSuffix(id, ".000") {
		issues = append(issues, fmt.Sprintf("attack %q has an invalid .000 sub-technique", s))
	}
	return issues
}
