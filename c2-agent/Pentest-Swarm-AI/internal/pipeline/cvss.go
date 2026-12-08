package pipeline

import (
	"fmt"
	"strings"
)

// cvssBaseMetrics are the eight required CVSS v3.x base metrics and their
// allowed values. We validate structure (not the numeric score) so a finding's
// cvss_vector can be checked for well-formedness before a report or an API
// relies on it.
var cvssBaseMetrics = map[string]map[string]bool{
	"AV": {"N": true, "A": true, "L": true, "P": true},
	"AC": {"L": true, "H": true},
	"PR": {"N": true, "L": true, "H": true},
	"UI": {"N": true, "R": true},
	"S":  {"U": true, "C": true},
	"C":  {"N": true, "L": true, "H": true},
	"I":  {"N": true, "L": true, "H": true},
	"A":  {"N": true, "L": true, "H": true},
}

// ValidateCVSSVector checks a CVSS v3.0/3.1 base vector for a valid prefix, all
// eight required base metrics, and allowed metric values. It returns the list of
// problems (empty = valid). An empty vector is treated as valid (optional field).
func ValidateCVSSVector(vector string) []string {
	v := strings.TrimSpace(vector)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, "/")
	if len(parts) == 0 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return []string{fmt.Sprintf("vector must start with CVSS:3.0 or CVSS:3.1, got %q", firstOr(parts, ""))}
	}

	seen := map[string]string{}
	var issues []string
	for _, p := range parts[1:] {
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 {
			issues = append(issues, fmt.Sprintf("malformed metric %q", p))
			continue
		}
		key, val := kv[0], kv[1]
		if allowed, ok := cvssBaseMetrics[key]; ok {
			if !allowed[val] {
				issues = append(issues, fmt.Sprintf("metric %s has invalid value %q", key, val))
			}
			seen[key] = val
		}
		// Temporal/environmental metrics are allowed but not validated here.
	}
	for metric := range cvssBaseMetrics {
		if _, ok := seen[metric]; !ok {
			issues = append(issues, fmt.Sprintf("missing required base metric %s", metric))
		}
	}
	return issues
}

func firstOr(s []string, def string) string {
	if len(s) > 0 {
		return s[0]
	}
	return def
}
