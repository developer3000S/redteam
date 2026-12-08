package pipeline

import (
	"fmt"
	"strings"
)

// RenderReportMarkdown produces a full, deterministic GitHub-flavored Markdown
// report from a set of findings. It composes the pipeline helpers end to end:
// the findings are first normalized on a COPY (the caller's slice is never
// mutated) — severity made consistent with CVSS (EnforceSeverityConsistency),
// OWASP backfilled from CWE (BackfillOWASP), duplicates merged by fingerprint
// (DedupAndMerge), and the result sorted most-severe-first
// (SortFindingsBySeverity) — then rendered as a header, a summary table
// (FindingsSummary.Markdown, which includes the verified line), and one section
// per finding.
func RenderReportMarkdown(findings []ReportFinding, title string) string {
	// Work on a copy so normalization never touches the caller's slice.
	work := append([]ReportFinding(nil), findings...)
	EnforceSeverityConsistency(work)
	BackfillOWASP(work)
	work = DedupAndMerge(work)
	SortFindingsBySeverity(work)

	summary := SummarizeFindings(work)

	var b strings.Builder
	t := strings.TrimSpace(title)
	if t == "" {
		t = "Penetration Test Report"
	}
	b.WriteString("# " + t + "\n\n")
	b.WriteString("## Summary\n\n")
	b.WriteString(summary.Markdown())
	b.WriteString("\n")

	if len(work) == 0 {
		b.WriteString("\n_No findings._\n")
		return b.String()
	}

	b.WriteString("\n## Findings\n")
	for i, f := range work {
		renderFinding(&b, i+1, f)
	}
	return b.String()
}

// renderFinding writes one finding's section to b.
func renderFinding(b *strings.Builder, n int, f ReportFinding) {
	title := strings.TrimSpace(f.Title)
	if title == "" {
		title = "(untitled)"
	}
	fmt.Fprintf(b, "\n### %d. %s\n\n", n, title)

	// Compact one-liner (reuses FindingOneLine).
	fmt.Fprintf(b, "%s\n\n", FindingOneLine(f))

	sev := strings.ToUpper(string(f.Severity.Normalize()))
	if f.CVSSScore > 0 {
		fmt.Fprintf(b, "- **Severity:** %s (CVSS %.1f)\n", sev, f.CVSSScore)
	} else {
		fmt.Fprintf(b, "- **Severity:** %s\n", sev)
	}
	if f.CWE != "" {
		if name := CWEName(f.CWE); name != "" {
			fmt.Fprintf(b, "- **CWE:** %s — %s\n", f.CWE, name)
		} else {
			fmt.Fprintf(b, "- **CWE:** %s\n", f.CWE)
		}
	}
	if f.OWASP != "" {
		fmt.Fprintf(b, "- **OWASP:** %s\n", f.OWASP)
	}
	if f.ATTACK != "" {
		fmt.Fprintf(b, "- **ATT&CK:** %s\n", f.ATTACK)
	}
	if comps := nonBlank(f.AffectedComponents); len(comps) > 0 {
		fmt.Fprintf(b, "- **Affected:** %s\n", strings.Join(comps, ", "))
	}

	if d := strings.TrimSpace(f.Description); d != "" {
		fmt.Fprintf(b, "\n%s\n", d)
	}

	if len(f.Evidence) > 0 {
		b.WriteString("\n**Evidence:**\n")
		for _, e := range f.Evidence {
			b.WriteString("- " + evidenceLine(e) + "\n")
		}
	}

	if r := strings.TrimSpace(f.Remediation); r != "" {
		fmt.Fprintf(b, "\n**Remediation:** %s\n", r)
	}

	if refs := CleanReferences(f.References); len(refs) > 0 {
		b.WriteString("\n**References:**\n")
		for _, ref := range refs {
			b.WriteString("- " + ref + "\n")
		}
	}
}

// evidenceLine renders one Evidence entry as a compact, single-line bullet. The
// content is shown only when it is short and single-line, to keep the report
// readable and deterministic (no unbounded command dumps).
func evidenceLine(e Evidence) string {
	parts := []string{}
	if t := strings.TrimSpace(e.Type); t != "" {
		parts = append(parts, "`"+t+"`")
	}
	if d := strings.TrimSpace(e.Description); d != "" {
		parts = append(parts, d)
	}
	line := strings.Join(parts, " — ")
	c := strings.TrimSpace(e.Content)
	if c != "" && !strings.ContainsAny(c, "\n\r") && len(c) <= 200 {
		if line != "" {
			line += ": "
		}
		line += "`" + c + "`"
	}
	if line == "" {
		return "(evidence)"
	}
	return line
}

// nonBlank returns the trimmed, non-empty members of in, preserving order.
func nonBlank(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}
