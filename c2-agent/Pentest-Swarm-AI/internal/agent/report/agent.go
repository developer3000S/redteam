package report

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/agent/exploit"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/attackgraph"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/llm"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/taxonomy"
)

// reportSectionMaxTokens is the output-token budget for each generated report
// section (executive summary, remediation, narrative). It is deliberately
// generous: reasoning models (GLM, Qwen, DeepSeek-R1) consume part of the
// budget on hidden reasoning tokens before any visible content, so a tight
// cap leaves the section blank. The visible text is short, so the extra
// ceiling costs nothing when the model doesn't reason.
const reportSectionMaxTokens = 6144

// ReportAgent generates professional pentest reports using LLM.
type ReportAgent struct {
	provider llm.Provider
}

// NewReportAgent creates a new report agent.
func NewReportAgent(provider llm.Provider) *ReportAgent {
	return &ReportAgent{provider: provider}
}

// Generate produces a full PentestReport from campaign data.
func (r *ReportAgent) Generate(ctx context.Context, campaign pipeline.Campaign, findings []pipeline.ClassifiedFinding, plan *pipeline.AttackPlan, results []pipeline.ExecutionResult) (*pipeline.PentestReport, error) {
	report := &pipeline.PentestReport{
		ID:          uuid.New(),
		CampaignID:  campaign.ID,
		Target:      campaign.Target,
		Objective:   campaign.Objective,
		GeneratedAt: time.Now(),
	}

	// Generate executive summary. Prepend a deterministic "At a glance" headline
	// so the summary is always present and factual — even when the LLM call
	// errors (previously it left the summary blank) — and leads with the numbers
	// a reader wants first: severity mix, how many were proven, and the fix plan.
	execSummary, err := r.generateSection(ctx, "executive_summary", campaign, findings)
	if err != nil {
		execSummary = ""
	}
	glance := atAGlance(findings, campaign.Objective)
	switch {
	case glance != "" && execSummary != "":
		report.ExecutiveSummary = glance + "\n\n" + execSummary
	case glance != "":
		report.ExecutiveSummary = glance
	default:
		report.ExecutiveSummary = execSummary
	}

	// Generate finding writeups
	for _, f := range findings {
		reportFinding := pipeline.ReportFinding{
			ID:                 f.ID,
			Title:              f.Title,
			Severity:           f.Severity,
			CVSSScore:          f.CVSSScore,
			CVSSVector:         f.CVSSVector,
			Description:        f.Description,
			Evidence:           f.Evidence,
			AffectedComponents: []string{f.Target},
			Reproduce:          f.Reproduce,
			Verified:           f.Verified,
			VerifiedBy:         f.VerifiedBy,
		}

		// Standardized taxonomy labels (OWASP Top 10 + CWE) from the finding's
		// category/title — the metadata enterprise security teams triage by.
		if tag, ok := taxonomy.Lookup(f.AttackCategory, f.Title); ok {
			reportFinding.OWASP = tag.OWASP
			reportFinding.CWE = tag.CWE
			reportFinding.ATTACK = tag.Attack
		}

		// Generate remediation for each finding
		remediation, err := r.generateRemediation(ctx, f)
		if err == nil {
			reportFinding.Remediation = remediation
		}

		report.Findings = append(report.Findings, reportFinding)
	}

	// Generate attack narrative
	if plan != nil {
		narrative, err := r.generateNarrative(ctx, campaign, plan, results)
		if err == nil {
			report.AttackNarrative = narrative
		}
		report.Techniques = collectTechniques(plan)
	}

	// COV-2: the chains the swarm composed/considered and whether each reached a
	// *proven* finding — with ATT&CK mapping — so coverage is honest (considered
	// vs. demonstrated), not an implied "all chains succeeded".
	report.ChainCoverage = summarizeChainCoverage(plan, findings)

	// Compose cross-finding kill-chains (info leak → credential → privesc → …)
	// across the whole engagement, not just within a single attack path.
	report.KillChains = summarizeKillChains(findings)

	// Plan the most-likely path to the objective over the attack graph.
	report.AttackPath = summarizeAttackPath(findings, campaign.Objective)

	// Rank the highest-leverage remediations by how many proven paths each closes.
	report.FixPlan = summarizeFixPlan(findings, campaign.Objective)
	report.FixPlanRanked = rankFixPlan(findings, campaign.Objective)

	// Build risk summary
	report.RiskSummary = buildRiskSummary(findings)

	// Generate remediation plan — ordered by attack-graph blast radius, then severity.
	report.RemediationPlan = buildRemediationPlan(findings, campaign.Objective)

	return report, nil
}

// atAGlance renders a deterministic one-line headline for the executive
// summary: finding count + severity mix, how many were proven by a live oracle,
// and the fix-plan ("N proven path(s); fixing K finding(s) closes X%"). Empty
// when there are no findings. It never calls the model, so it's always present.
func atAGlance(findings []pipeline.ClassifiedFinding, objective string) string {
	if len(findings) == 0 {
		return ""
	}
	var crit, high, verified int
	for _, f := range findings {
		switch strings.ToLower(string(f.Severity)) {
		case "critical":
			crit++
		case "high":
			high++
		}
		if f.Verified {
			verified++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**At a glance:** %d finding(s)", len(findings))
	if crit+high > 0 {
		fmt.Fprintf(&b, " (%d critical, %d high)", crit, high)
	}
	if verified > 0 {
		fmt.Fprintf(&b, "; %d proven against the live target", verified)
	}
	b.WriteString(".")

	g := attackgraph.BuildFromFindings(findings, objective)
	plan := g.FixPlanToObjective(attackgraph.ObjectiveID(), 0)
	if plan.TotalPaths > 0 {
		closed := 0
		for _, fi := range plan.MinimalSet {
			closed += fi.PathsCut
		}
		pct := float64(closed) / float64(plan.TotalPaths) * 100
		fmt.Fprintf(&b, " %d proven path(s) to the objective; fixing %d finding(s) closes %.0f%% of them.",
			plan.TotalPaths, len(plan.MinimalSet), pct)
	}
	return b.String()
}

// summarizeAttackPath plans the most-likely path from an unauthenticated entry
// to the objective over the attack graph built from the findings, and renders
// it as report lines. Empty when the objective isn't reachable from the findings.
func summarizeAttackPath(findings []pipeline.ClassifiedFinding, objective string) []string {
	g := attackgraph.BuildFromFindings(findings, objective)
	_, path, prob := g.BestPathToObjective(attackgraph.ObjectiveID())
	if len(path) == 0 {
		return nil
	}
	label := strings.TrimSpace(objective)
	if label == "" {
		label = "full compromise"
	}
	fallbacks := g.StepFallbacks(path, attackgraph.ObjectiveID())
	out := []string{fmt.Sprintf("Most-likely path to %q — %.0f%% combined exploitability:", label, prob*100)}
	for i, e := range path {
		fl, tl := e.From, e.To
		if n := g.Node(e.From); n != nil && n.Label != "" {
			fl = n.Label
		}
		if n := g.Node(e.To); n != nil && n.Label != "" {
			tl = n.Label
		}
		line := fmt.Sprintf("%d. %s → [%s] → %s", i+1, fl, e.Type, tl)
		if e.Verified {
			// A step an external oracle proved is certain, not estimated — mark
			// it so the reader knows the path isn't purely scored.
			line += " ✅ verified"
		}
		// If this step fails, name the best alternate route that still reaches
		// the objective — so the reader (and a re-run) knows the path is robust.
		if i < len(fallbacks) && len(fallbacks[i]) > 0 {
			alt := fallbacks[i][0]
			al := alt.To
			if n := g.Node(alt.To); n != nil && n.Label != "" {
				al = n.Label
			}
			line += fmt.Sprintf("  (fallback: → [%s] → %s, %.0f%%)", alt.Type, al, alt.Exploitability*100)
		}
		out = append(out, line)
	}
	return out
}

// summarizeFixPlan ranks the findings by how many proven entry→objective paths
// each one's remediation would neutralize, then lists a greedy minimal set that
// closes the whole surface — the "fix these N → close X% of proven paths" view.
// Empty when the objective isn't reachable (no paths to prioritize over).
func summarizeFixPlan(findings []pipeline.ClassifiedFinding, objective string) []string {
	g := attackgraph.BuildFromFindings(findings, objective)
	plan := g.FixPlanToObjective(attackgraph.ObjectiveID(), 0)
	if plan.TotalPaths == 0 || len(plan.PerFinding) == 0 {
		return nil
	}
	out := []string{fmt.Sprintf("%d proven path(s) to the objective. Ranked by proven paths closed, not severity count:", plan.TotalPaths)}
	// Top single-fix leverage (cap the list so a huge finding set stays readable).
	const maxRows = 8
	for i, fi := range plan.PerFinding {
		if i >= maxRows {
			out = append(out, fmt.Sprintf("…and %d more findings.", len(plan.PerFinding)-maxRows))
			break
		}
		out = append(out, fmt.Sprintf("- Fix %q (%s): closes %d/%d paths (%.0f%%); best surviving path %.0f%%.",
			fi.Label, fi.Class, fi.PathsCut, fi.PathsTotal, fi.FractionCut*100, fi.ProbAfter*100))
	}
	// The minimal set that neutralizes the whole surface.
	if len(plan.MinimalSet) > 0 {
		labels := make([]string, 0, len(plan.MinimalSet))
		for _, fi := range plan.MinimalSet {
			labels = append(labels, fmt.Sprintf("%q", fi.Label))
		}
		verb := "closes every proven path"
		if !plan.ClosesAll {
			verb = "closes every path that has a remediable root cause"
		}
		out = append(out, fmt.Sprintf("Minimal fix set (%d): %s — %s.",
			len(plan.MinimalSet), strings.Join(labels, ", "), verb))
	}
	return out
}

// rankFixPlan returns the structured fix-plan ranking (per finding: proven
// paths its fix closes + whether it's in the minimal surface-closing set), for
// SARIF/API consumers that want to prioritize by paths-closed rather than CVSS.
// Empty when the objective isn't reachable from the findings.
func rankFixPlan(findings []pipeline.ClassifiedFinding, objective string) []pipeline.FixRank {
	g := attackgraph.BuildFromFindings(findings, objective)
	plan := g.FixPlanToObjective(attackgraph.ObjectiveID(), 0)
	if plan.TotalPaths == 0 || len(plan.PerFinding) == 0 {
		return nil
	}
	inMinimal := map[string]bool{}
	for _, fi := range plan.MinimalSet {
		inMinimal[fi.NodeID] = true
	}
	out := make([]pipeline.FixRank, 0, len(plan.PerFinding))
	for _, fi := range plan.PerFinding {
		out = append(out, pipeline.FixRank{
			Finding:      fi.Label,
			Class:        fi.Class,
			PathsCut:     fi.PathsCut,
			PathsTotal:   fi.PathsTotal,
			FractionCut:  fi.FractionCut,
			InMinimalSet: inMinimal[fi.NodeID],
		})
	}
	return out
}

// summarizeChainCoverage reports the chains the swarm composed/considered and,
// for each, whether it reached a *proven* (oracle-verified) finding — the
// honest "chains considered → proven" view (COV-2), mapped to ATT&CK.
// A chain is "proven" when any of its target findings was verified; otherwise it
// was considered/attempted but not demonstrated. Empty when no plan exists.
func summarizeChainCoverage(plan *pipeline.AttackPlan, findings []pipeline.ClassifiedFinding) []string {
	if plan == nil || len(plan.Paths) == 0 {
		return nil
	}
	verified := map[uuid.UUID]bool{}
	for _, f := range findings {
		if f.Verified {
			verified[f.ID] = true
		}
	}
	proven := 0
	rows := make([]string, 0, len(plan.Paths))
	for _, p := range plan.Paths {
		status := "considered"
		for _, fid := range p.TargetFindingIDs {
			if verified[fid] {
				status = "✅ proven"
				proven++
				break
			}
		}
		name := p.Name
		if name == "" {
			name = "unnamed chain"
		}
		line := fmt.Sprintf("- %s — **%s**", name, status)
		if p.ExpectedImpact != "" {
			line += " · impact: " + p.ExpectedImpact
		}
		if tech := lastTechnique(p); tech != "" {
			line += " · " + mitreLabel(tech)
		}
		rows = append(rows, line)
	}
	header := fmt.Sprintf("%d chain(s) composed/considered; %d reached a proven finding.", len(plan.Paths), proven)
	return append([]string{header}, rows...)
}

// lastTechnique returns the ATT&CK technique id of a chain's final step, if any.
func lastTechnique(p pipeline.AttackPath) string {
	for i := len(p.Steps) - 1; i >= 0; i-- {
		if p.Steps[i].TechniqueID != "" {
			return p.Steps[i].TechniqueID
		}
	}
	return ""
}

// summarizeKillChains composes cross-finding kill-chains from the findings and
// renders each as a one-line "A → B  [severity]" summary for the report.
func summarizeKillChains(findings []pipeline.ClassifiedFinding) []string {
	chains := exploit.NewPathBuilder().BuildKillChains(findings)
	out := make([]string, 0, len(chains))
	for _, c := range chains {
		impact := c.ExpectedImpact
		if impact == "" {
			impact = "unknown"
		}
		tech := ""
		if n := len(c.Steps); n > 0 && c.Steps[n-1].TechniqueID != "" {
			tech = " · " + mitreLabel(c.Steps[n-1].TechniqueID)
		}
		out = append(out, fmt.Sprintf("%s  [%s%s]", c.Name, impact, tech))
	}
	return out
}

// collectTechniques gathers the distinct ATT&CK technique IDs used across
// an attack plan's steps, in first-seen order, so the report can show which
// ATT&CK techniques the swarm actually exercised.
func collectTechniques(plan *pipeline.AttackPlan) []string {
	if plan == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range plan.Paths {
		for _, s := range p.Steps {
			id := strings.TrimSpace(s.TechniqueID)
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

func (r *ReportAgent) generateSection(ctx context.Context, section string, campaign pipeline.Campaign, findings []pipeline.ClassifiedFinding) (string, error) {
	var prompt string
	switch section {
	case "executive_summary":
		// Compte reel par severite plutot que d'affirmer a tort au modele
		// que tous les findings sont "critical, high-severity" (bug d'origine:
		// le prompt utilisait len(findings) avec un texte fixe mentionnant
		// "critical, high-severity" quelle que soit la severite reelle).
		var critical, high, medium, low, info int
		for _, f := range findings {
			switch f.Severity {
			case pipeline.SeverityCritical:
				critical++
			case pipeline.SeverityHigh:
				high++
			case pipeline.SeverityMedium:
				medium++
			case pipeline.SeverityLow:
				low++
			default:
				info++
			}
		}
		prompt = fmt.Sprintf(
			"Write a 2-3 paragraph executive summary for a penetration test report.\nTarget: %s\nObjective: %s\nFindings by severity: %d critical, %d high, %d medium, %d low, %d info (total %d).\nBase every claim strictly on these counts and the finding titles provided elsewhere in the report — do not invent vulnerability types, data exposure, or business impact that isn't supported by the findings. If there are 0 critical and 0 high findings, say so plainly rather than describing the results as critical. Focus on business risk, not technical details. Write for a non-technical audience.",
			campaign.Target, campaign.Objective, critical, high, medium, low, info, len(findings),
		)
	default:
		return "", fmt.Errorf("unknown section: %s", section)
	}

	resp, err := r.provider.Complete(ctx, llm.CompletionRequest{
		SystemPrompt: "You are a professional penetration testing report writer. Write clear, concise, and actionable content.",
		Messages:     []llm.Message{{Role: "user", Content: prompt}},
		// Reasoning models (GLM, Qwen, DeepSeek-R1) spend part of the token
		// budget on hidden reasoning before emitting visible content. A tight
		// budget gets consumed by reasoning and the visible answer comes back
		// empty (finish_reason=length), leaving the section blank in the
		// report. Give ample headroom — the visible summary is still short.
		MaxTokens:   reportSectionMaxTokens,
		Temperature: 0.3,
	})
	if err != nil {
		return "", err
	}

	return resp.Content, nil
}

func (r *ReportAgent) generateRemediation(ctx context.Context, finding pipeline.ClassifiedFinding) (string, error) {
	description := finding.Description
	if description == "" {
		// La description peut arriver vide depuis le classifier (deja
		// observe en degraded mode). Sans ce garde-fou, le modele demande
		// des precisions a l'utilisateur en plein milieu du rapport livre
		// au lieu de produire une remediation generique exploitable.
		description = "No detailed description was captured for this finding. Base your remediation on the title, severity, and target alone."
	}
	resp, err := r.provider.Complete(ctx, llm.CompletionRequest{
		SystemPrompt: "You are a security remediation expert. Provide specific, actionable remediation steps. Never ask the user for more information or offer alternative tailored plans — this text goes directly into a delivered report with no follow-up turn. If the input lacks detail, give the best generic remediation for the finding type and say nothing about the missing detail.",
		Messages: []llm.Message{
			{
				Role:    "user",
				Content: fmt.Sprintf("Provide remediation steps for this vulnerability:\nTitle: %s\nSeverity: %s\nCVSS: %.1f\nDescription: %s", finding.Title, finding.Severity, finding.CVSSScore, description),
			},
		},
		// Headroom for reasoning-model thinking tokens — see generateSection.
		MaxTokens:   reportSectionMaxTokens,
		Temperature: 0.2,
	})
	if err != nil {
		return "", err
	}
	return resp.Content, nil
}

func (r *ReportAgent) generateNarrative(ctx context.Context, campaign pipeline.Campaign, plan *pipeline.AttackPlan, results []pipeline.ExecutionResult) (string, error) {
	// Pass the real detail of each step (command, success/failure, output
	// excerpt) rather than simple counters. Without this, the model has no
	// data on what actually happened and invents a generic story
	// (nmap/dirb/Burp Suite, SQLi/XSS tested...) unrelated to the steps that
	// were really executed or blocked.
	var resultsBuilder strings.Builder
	if len(results) == 0 {
		resultsBuilder.WriteString("No steps executed (all planned steps were blocked before execution).")
	}
	for i, res := range results {
		status := "FAILED"
		if res.Success {
			status = "SUCCEEDED"
		}
		output := res.Output
		if len(output) > 500 {
			output = output[:500] + "... (truncated)"
		}
		fmt.Fprintf(&resultsBuilder, "Step %d [%s]: command=%q output=%q\n",
			i+1, status, res.CommandExecuted, output)
	}

	resp, err := r.provider.Complete(ctx, llm.CompletionRequest{
		SystemPrompt: "You are a penetration testing report writer. Write the attack narrative as a sequence of events, telling the story of this penetration test from initial recon to final findings. Base every step strictly on the execution log provided — never invent tools, commands, or outcomes that are not in that log. If a step was blocked or failed, say so plainly rather than describing a fictional successful test.",
		Messages: []llm.Message{
			{
				Role: "user",
				Content: fmt.Sprintf(
					"Write an attack narrative for target %s. Planner reasoning: %s\n\nActual execution log (%d steps):\n%s",
					campaign.Target, plan.Reasoning, len(results), resultsBuilder.String(),
				),
			},
		},
		// Headroom for reasoning-model thinking tokens — see generateSection.
		MaxTokens:   reportSectionMaxTokens,
		Temperature: 0.3,
	})
	if err != nil {
		return "", err
	}
	return resp.Content, nil
}

func buildRiskSummary(findings []pipeline.ClassifiedFinding) pipeline.RiskSummary {
	summary := pipeline.RiskSummary{}
	for _, f := range findings {
		switch f.Severity {
		case pipeline.SeverityCritical:
			summary.CriticalCount++
		case pipeline.SeverityHigh:
			summary.HighCount++
		case pipeline.SeverityMedium:
			summary.MediumCount++
		case pipeline.SeverityLow:
			summary.LowCount++
		case pipeline.SeverityInformational:
			summary.InfoCount++
		}
	}

	switch {
	case summary.CriticalCount > 0:
		summary.OverallRisk = "critical"
	case summary.HighCount > 0:
		summary.OverallRisk = "high"
	case summary.MediumCount > 0:
		summary.OverallRisk = "medium"
	default:
		summary.OverallRisk = "low"
	}

	return summary
}

// buildRemediationPlan orders the remediation table by blast radius — how many
// proven entry→objective paths each fix closes (the attack-graph fix plan) —
// then by severity for findings not on any proven path. This makes the plan
// "fix-first": the choke point every path crosses outranks a high-severity leaf
// nothing depends on. The Impact column shows the paths closed when applicable.
func buildRemediationPlan(findings []pipeline.ClassifiedFinding, objective string) []pipeline.RemediationItem {
	g := attackgraph.BuildFromFindings(findings, objective)
	plan := g.FixPlanToObjective(attackgraph.ObjectiveID(), 0)
	leverage := make(map[string]attackgraph.FixImpact, len(plan.PerFinding))
	for _, fi := range plan.PerFinding {
		leverage[fi.Label] = fi // keyed by finding title (node label)
	}

	ordered := append([]pipeline.ClassifiedFinding(nil), findings...)
	sort.SliceStable(ordered, func(i, j int) bool {
		li, oki := leverage[ordered[i].Title]
		lj, okj := leverage[ordered[j].Title]
		if oki != okj {
			return oki // findings on a proven path come first
		}
		if oki && okj && li.PathsCut != lj.PathsCut {
			return li.PathsCut > lj.PathsCut
		}
		return severityWeight(ordered[i].Severity) > severityWeight(ordered[j].Severity)
	})

	items := make([]pipeline.RemediationItem, 0, len(ordered))
	for i, f := range ordered {
		impact := string(f.Severity)
		if li, ok := leverage[f.Title]; ok {
			impact = fmt.Sprintf("%s · closes %d/%d proven path(s)", f.Severity, li.PathsCut, li.PathsTotal)
		}
		items = append(items, pipeline.RemediationItem{
			Priority: i + 1,
			Finding:  f.Title,
			Action:   "Remediate " + f.Title,
			Effort:   estimateEffort(f.Severity),
			Impact:   impact,
		})
	}
	return items
}

// severityWeight ranks a severity for ordering (higher = more severe).
func severityWeight(s pipeline.Severity) int {
	switch strings.ToLower(string(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func estimateEffort(severity pipeline.Severity) string {
	switch severity {
	case pipeline.SeverityCritical:
		return "immediate"
	case pipeline.SeverityHigh:
		return "1-2 days"
	case pipeline.SeverityMedium:
		return "1 week"
	default:
		return "low priority"
	}
}
