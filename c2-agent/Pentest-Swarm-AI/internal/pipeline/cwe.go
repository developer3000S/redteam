package pipeline

import (
	"regexp"
	"strconv"
	"strings"
)

// CWE identifier helpers. Findings arrive with CWE in many shapes ("cwe-89",
// "89", "CWE 89", "CWE:89"); these fold them onto the canonical "CWE-<n>" form
// the rest of the pipeline (owasp.go, audit.go) expects.

// cweDigitsRe pulls the numeric id out of any CWE spelling.
var cweDigitsRe = regexp.MustCompile(`(?i)^\s*(?:cwe)?[\s:_-]*(\d+)\s*$`)

// CWEID extracts the numeric CWE id from any common spelling, or 0 when the
// input holds no parseable CWE number.
func CWEID(s string) int {
	m := cweDigitsRe.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

// NormalizeCWE returns the canonical "CWE-<n>" form from inputs like "cwe-89",
// "89", "CWE 89" or "CWE:89". It returns "" when the input carries no valid CWE
// id, so callers can leave the field empty rather than store a malformed label.
func NormalizeCWE(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	if n := CWEID(s); n > 0 {
		return "CWE-" + strconv.Itoa(n)
	}
	return ""
}
