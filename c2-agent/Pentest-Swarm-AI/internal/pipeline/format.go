package pipeline

import (
	"fmt"
	"strings"
)

// FindingOneLine renders a finding as a compact, deterministic single line for a
// console summary, log, or diff list, e.g.:
//
//	[CRITICAL] SQL Injection — https://x/search?q= (CWE-89, CVSS 9.8) ✓verified
//
// The severity is normalized and upper-cased; the first affected component (if
// any) follows an em dash; CWE and a non-zero CVSS score are gathered into a
// trailing parenthesis; and a verified finding gets a "✓verified" badge (an
// unverified one omits it entirely). The output contains no newlines.
func FindingOneLine(f ReportFinding) string {
	var b strings.Builder

	sev := strings.ToUpper(strings.TrimSpace(string(f.Severity.Normalize())))
	if sev == "" {
		sev = "UNKNOWN"
	}
	b.WriteString("[" + sev + "] ")

	title := strings.TrimSpace(f.Title)
	if title == "" {
		title = "(untitled)"
	}
	b.WriteString(title)

	if comp := firstComponent(f.AffectedComponents); comp != "" {
		b.WriteString(" — " + comp)
	}

	var tokens []string
	if cwe := strings.TrimSpace(f.CWE); cwe != "" {
		tokens = append(tokens, cwe)
	}
	if f.CVSSScore > 0 {
		tokens = append(tokens, fmt.Sprintf("CVSS %.1f", f.CVSSScore))
	}
	if len(tokens) > 0 {
		b.WriteString(" (" + strings.Join(tokens, ", ") + ")")
	}

	if f.Verified {
		b.WriteString(" ✓verified")
	}

	return b.String()
}

// firstComponent returns the first non-blank affected component, trimmed.
func firstComponent(components []string) string {
	for _, c := range components {
		if t := strings.TrimSpace(c); t != "" {
			return t
		}
	}
	return ""
}
