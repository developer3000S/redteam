package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/agent/classifier"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/agent/exploit"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/agent/prompts"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/agent/recon"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/agent/report"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/attackgraph"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/config"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/llm"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/memory"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/scope"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/suite"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/tools"
)

// CampaignConfig holds everything needed to run a campaign.
type CampaignConfig struct {
	Target    string
	Scope     []string // domains and/or CIDRs
	Objective string
	Mode      string
	DryRun    bool
	OutputDir string
	Format    string
	Provider  string // override config provider
	APIKey    string // override config API key

	// DemoTarget selects which offline demo scenario RunDemoReplay replays
	// (e.g. "crapi", "vampi", "dvga", "nodegoat"). Empty defaults to crAPI.
	// Ignored outside the --demo path.
	DemoTarget string

	// Context is an optional path to a folder of the operator's own material
	// (prior pentest reports, tool output, a codebase) to inform the run.
	// Carried through now; full ingestion is on the roadmap (not yet consumed).
	Context string

	// DiscoveryBundle is an optional path to a Hayagriva DiscoveryBundle
	// envelope (JSON). When set, its endpoints warm-start the board via the
	// suite seam — the P2 path for consuming external discovery. The in-tree
	// ReconAgent still runs as a fallback.
	DiscoveryBundle string

	// Guardrails (SAFE-7). ExcludeScope lists CIDRs/IPs that are explicitly
	// out of bounds even if they fall inside an allowed range (e.g. carve out a
	// prod box). AllowedPorts, when non-empty, restricts testing to those ports
	// (empty = all). MaxRPS caps the active-probe request rate (0 = default).
	ExcludeScope []string
	AllowedPorts []int
	MaxRPS       float64

	// ExplorationBias scales pheromone weights in the swarm path.
	// "", "med" = default (1.0×); "low" = 0.7× (depth-first); "high" = 1.3× (breadth-first).
	ExplorationBias string

	// MaxCostUSD is a hard per-run spend cap. When >0, a watcher on the LLM
	// cost meter winds the campaign down (graceful CAMPAIGN_COMPLETE) as soon
	// as cumulative spend reaches it — so an autonomous run can't quietly burn
	// hundreds of dollars. 0 means no cap. Enforced on both paths: the swarm
	// polls the meter on a 3s ticker; the sequential runner checks at phase
	// boundaries (see Run).
	MaxCostUSD float64

	// StopRequested, when non-nil, is polled/selected as a manual killswitch
	// (e.g. a "Stop" button on the web dashboard). Closing it winds the
	// campaign down the same way the cost cap does — via the swarm's select
	// loop, or at the next phase boundary in the sequential runner.
	StopRequested <-chan struct{}

	// Jev false-positive filter: when JevEnabled and JevAPIKey are set, the
	// final graded findings are scored by TypeSafe's Jev "System One" model and
	// those below JevThreshold P(true-positive) are dropped as likely false
	// positives. Off by default; fails open (keeps findings) on any API error.
	JevEnabled   bool
	JevAPIKey    string
	JevThreshold float64 // default 0.5 when <= 0

	// JevAdaptive turns on adaptive attack-path scoring: the swarm's exploit
	// agent asks Jev to score its candidate attack strategies against live state
	// and pursues the best-scored ones first, weighting pheromone by the score.
	// Reuses JevAPIKey. Off by default; fails open to a heuristic ranking.
	JevAdaptive bool

	// PublishThreshold is the minimum pheromone a finding must have to
	// appear in the final report. Default (0.5) is "bugbounty mode" —
	// only verified / not-superseded findings ship. 0.1 is "aggressive
	// mode" which includes suspected-but-unverified findings.
	PublishThreshold float64

	// Assist, when true, prompts the operator y/N before every executed
	// step. Designed for researchers running against fragile programs
	// where breaking the relationship is more costly than slower scans.
	// See cli.assistConfirm for the TTY implementation.
	Assist bool

	// SafeMode forwards the --safe-mode flag to the exploit executor,
	// which blocks destructive tokens (rm, DROP, kill, chmod, …) before
	// they run. Required when the program disallows automated scanning
	// or when scanning fragile production targets where an accidental
	// destructive command would breach the engagement. See #44.1.
	SafeMode bool

	// NucleiSeverity is the severity filter for the recon nuclei scan.
	// Empty leaves nuclei on its default (critical,high,medium). Widening
	// it to include low,info surfaces configuration findings (missing
	// security headers, exposed docs) at the cost of a longer scan.
	NucleiSeverity []string

	// ActiveScan enables the active web-app attack tools (dalfox, sqlmap,
	// nikto, ffuf) for URL targets, which probe for exploitable XSS/SQLi
	// rather than only fingerprinting. Slower and more intrusive.
	ActiveScan bool

	// AuthHeaders is a user-supplied authenticated session (Bearer/cookies/
	// headers) injected into the swarm's outbound HTTP so authenticated surface
	// (IDOR/BOLA, BFLA, account takeover, mass assignment) is reachable. Empty
	// means unauthenticated testing.
	AuthHeaders map[string]string

	// Browser enables headless-browser recon: URL targets are rendered in a real
	// Chromium-family browser and the back-end API calls the frontend makes are
	// harvested into the endpoint surface. Reaches JS single-page apps and gets
	// past JS challenges a plain HTTP client can't. Opt-in; needs a browser
	// binary (Brave/Chrome/Chromium).
	Browser bool

	// VerifyPoC turns on closed-loop PoC self-verification: the report agent
	// runs each generated proof-of-concept against the target and marks it
	// VERIFIED only if it actually fires. Executes LLM-authored code, so it is
	// opt-in and ignored under DryRun/SafeMode. Needs python3 on PATH.
	VerifyPoC bool

	// VerifyOracles turns on external verification oracles (--verify): at the
	// classifier handoff, a high-stakes finding carrying a re-proof recipe is
	// confirmed against the live target by a non-LLM oracle — an out-of-band
	// callback, a differential response, or a timing signal — and its verdict
	// is trusted over any model claim. Sends real (non-weaponized) requests, so
	// it is opt-in and ignored under DryRun/SafeMode. Uses interactsh-client for
	// the OOB oracle when present on PATH.
	VerifyOracles bool
}

// EventCallback is called for every campaign event (for TUI/streaming).
type EventCallback func(event pipeline.CampaignEvent)

// Runner executes a full campaign pipeline.
type Runner struct {
	cfg         *config.Config
	memoryStore *memory.MemoryStore
	cleanup     pipeline.CleanupRegistryIface
	strict      bool
	assist      exploit.ConfirmFunc // optional; nil = no human-in-the-loop
}

// Option customizes Runner construction.
type Option func(*Runner)

// WithCleanupRegistry attaches a cleanup registry (Postgres or memory).
// If no option is passed, the runner falls back to an in-memory registry
// that executes cleanup commands via /bin/sh -c.
func WithCleanupRegistry(reg pipeline.CleanupRegistryIface) Option {
	return func(r *Runner) { r.cleanup = reg }
}

// WithStrictLLM turns any LLM error into a fatal campaign failure.
// Without strict mode, the runner continues with degraded output but
// emits error events to the stream.
func WithStrictLLM() Option {
	return func(r *Runner) { r.strict = true }
}

// WithAssistConfirmer wires a human-in-the-loop hook that's called
// before every executed step in assist mode (4.6.4). Only fires when
// CampaignConfig.Assist is also true — the option installs the
// callback; the flag turns it on.
func WithAssistConfirmer(fn exploit.ConfirmFunc) Option {
	return func(r *Runner) { r.assist = fn }
}

// NewRunner creates a campaign runner.
func NewRunner(cfg *config.Config, opts ...Option) *Runner {
	ms := memory.NewMemoryStore()
	_ = ms.Load(memory.DefaultPath()) // MEM-1: carry learnings across campaigns
	r := &Runner{
		cfg:         cfg,
		memoryStore: ms,
	}
	for _, opt := range opts {
		opt(r)
	}
	if r.cleanup == nil {
		r.cleanup = pipeline.NewMemoryCleanupRegistry(pipeline.DefaultCleanupExec)
	}
	return r
}

// Run executes a complete penetration test campaign.
func (r *Runner) Run(ctx context.Context, cc CampaignConfig, onEvent EventCallback) error {
	start := time.Now()
	campaignID := uuid.New()

	// Build scope definition
	scopeDef, err := buildScope(cc.Scope, cc.ExcludeScope, cc.AllowedPorts)
	if err != nil {
		return fmt.Errorf("invalid scope: %w", err)
	}

	// Create campaign
	campaign := pipeline.Campaign{
		ID:        campaignID,
		Name:      fmt.Sprintf("scan-%s-%s", cc.Target, time.Now().Format("20060102-150405")),
		Target:    cc.Target,
		Objective: cc.Objective,
		Status:    pipeline.StatusPlanned,
		Mode:      pipeline.CampaignMode(cc.Mode),
		Scope: pipeline.ScopeDefinition{
			AllowedDomains: scopeDef.AllowedDomains,
			AllowedCIDRs:   scopeDef.AllowedCIDRs,
		},
		CreatedAt: time.Now(),
	}

	emit := func(eventType pipeline.EventType, agent, detail string) {
		if onEvent != nil {
			onEvent(pipeline.CampaignEvent{
				ID:         uuid.New(),
				CampaignID: campaignID,
				Timestamp:  time.Now(),
				EventType:  eventType,
				AgentName:  agent,
				Detail:     detail,
			})
		}
	}

	// State machine
	sm := pipeline.NewStateMachine(&campaign, func(e pipeline.CampaignEvent) {
		if onEvent != nil {
			onEvent(e)
		}
	})

	// Initialize LLM provider
	orchestratorCfg := r.cfg.Orchestrator
	if cc.Provider != "" {
		orchestratorCfg.Provider = cc.Provider
	}
	if cc.APIKey != "" {
		orchestratorCfg.APIKey = cc.APIKey
	}

	provider, err := prompts.NewProviderWithRetry(orchestratorCfg)
	if err != nil {
		return fmt.Errorf("failed to create LLM provider: %w", err)
	}

	// One cost meter under the sequential provider, mirroring the swarm path
	// (swarm_runner.go meters every agent provider with this). Without it
	// CampaignConfig.MaxCostUSD is silently a no-op on this, the default path.
	meter := llm.NewMeter(orchestratorCfg.Model)
	provider = meter.Wrap(provider)

	// Budget + killswitch enforcement on the sequential path. The swarm winds
	// down mid-flight (3s ticker + CAMPAIGN_COMPLETE → report on partial
	// state); this pipeline is phase-serial, so the same hard cap
	// (CampaignConfig.MaxCostUSD) and manual killswitch (StopRequested) are
	// checked at phase boundaries: once triggered, no new phase starts — and
	// therefore no new provider calls are made — while the report still
	// generates on the partial state, matching the swarm's wind-down.
	var windDownOnce sync.Once
	windDown := func(reason string) {
		windDownOnce.Do(func() {
			emit(pipeline.EventMilestone, "cost", reason)
		})
	}
	budgetStopped := func() bool {
		select {
		case <-cc.StopRequested:
			windDown("killswitch engaged — winding down")
			return true
		default:
		}
		if cc.MaxCostUSD > 0 {
			if _, spent := meter.Snapshot(); spent >= cc.MaxCostUSD {
				windDown(fmt.Sprintf("cost cap $%.2f reached (spent $%.3f) — winding down", cc.MaxCostUSD, spent))
				return true
			}
		}
		return false
	}

	emit(pipeline.EventStateChange, "engine", "Campaign initialized")

	// Always run registered cleanup on exit — normal completion, failure,
	// or context cancellation (SIGINT). Uses a detached context so cleanup
	// still runs after the campaign context is canceled.
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanupCancel()
		if rep := r.cleanup.RunCleanup(cleanupCtx, campaignID); rep != nil && rep.TotalCount > 0 {
			emit(pipeline.EventMilestone, "cleanup",
				fmt.Sprintf("Cleanup ran %d actions (%d executed, %d failed)",
					rep.TotalCount, len(rep.Executed), len(rep.Failed)))
		}
	}()

	// --- Phase 1: RECON ---
	if err := sm.Start(); err != nil {
		return err
	}
	if err := sm.BeginRecon(); err != nil {
		return err
	}

	emit(pipeline.EventThought, "orchestrator", fmt.Sprintf("Starting reconnaissance on %s", cc.Target))

	coordinator := tools.NewCoordinator()
	// Warn loudly when a tool binary is missing, rather than silently
	// skipping it and reporting zero findings. See swarm_runner.go for the
	// rationale; `pentestswarm doctor` lists the install commands.
	coordinator.SetHooks(&tools.ToolHooks{
		OnSkip: func(name, _, reason string) {
			emit(pipeline.EventError, "recon",
				fmt.Sprintf("skipped %s — %s (run 'pentestswarm doctor' for install commands)", name, reason))
		},
	})

	reconOpts := []recon.Option{
		recon.WithErrorSink(func(err error) {
			emit(pipeline.EventError, "recon", err.Error())
		}),
	}
	if r.strict {
		reconOpts = append(reconOpts, recon.WithStrict())
	}
	if len(cc.NucleiSeverity) > 0 {
		reconOpts = append(reconOpts, recon.WithNucleiSeverity(cc.NucleiSeverity))
	}
	reconOpts = append(reconOpts, recon.WithActiveScan(cc.ActiveScan))
	reconAgent := recon.NewReconAgent(provider, coordinator, reconOpts...)
	reconPlan := reconAgent.PlanRecon(cc.Target)

	emit(pipeline.EventToolCall, "recon", fmt.Sprintf("Running tools: %s", strings.Join(reconPlan.ToolOrder, ", ")))

	surface, err := reconAgent.Execute(ctx, reconPlan, &scope.ScopeDefinition{
		AllowedDomains: scopeDef.AllowedDomains,
		AllowedCIDRs:   scopeDef.AllowedCIDRs,
	}, campaignID)
	if err != nil {
		emit(pipeline.EventError, "recon", fmt.Sprintf("Recon failed: %s", err))
		_ = sm.Fail("recon failed") // real error is returned below; transition error is not actionable
		return fmt.Errorf("recon failed: %w", err)
	}

	emit(pipeline.EventToolResult, "recon", fmt.Sprintf("Found %d subdomains, %d hosts, %d endpoints",
		len(surface.Subdomains), len(surface.Hosts), len(surface.Endpoints)))

	// --- Phase 2: CLASSIFY ---
	if err := sm.BeginClassifying(); err != nil {
		return err
	}

	// Budget/killswitch boundary: if the cap (or the killswitch) fired during
	// recon, skip classification and report on the empty partial state.
	findingSet := &pipeline.ClassifiedFindingSet{}
	if !budgetStopped() {
		emit(pipeline.EventThought, "orchestrator", "Classifying findings — mapping CVEs, scoring CVSS, filtering false positives")

		classifierOpts := []classifier.Option{
			classifier.WithErrorSink(func(err error) {
				emit(pipeline.EventError, "classifier", err.Error())
			}),
		}
		if r.strict {
			classifierOpts = append(classifierOpts, classifier.WithStrict())
		}
		classifierAgent := classifier.NewClassifierAgent(provider, classifierOpts...)

		// Build raw findings from attack surface
		rawFindings := extractRawFindings(surface, campaignID)

		emit(pipeline.EventToolCall, "classifier", fmt.Sprintf("Classifying %d raw findings", len(rawFindings)))

		findingSet, err = classifierAgent.Classify(ctx, campaignID, rawFindings)
		if err != nil {
			emit(pipeline.EventError, "classifier", fmt.Sprintf("Classification failed: %s", err))
			_ = sm.Fail("classification failed") // real error is returned below; transition error is not actionable
			return fmt.Errorf("classification failed: %w", err)
		}

		for _, f := range findingSet.Findings {
			// Carry the full finding in event.Data so the API / dashboard can
			// render severity and CVSS without re-parsing the detail string.
			data, _ := json.Marshal(f)
			if onEvent != nil {
				onEvent(pipeline.CampaignEvent{
					ID:         uuid.New(),
					CampaignID: campaignID,
					Timestamp:  time.Now(),
					EventType:  pipeline.EventFindingDiscovered,
					AgentName:  "classifier",
					Detail:     fmt.Sprintf("[%s] %s (CVSS: %.1f) on %s", strings.ToUpper(string(f.Severity)), f.Title, f.CVSSScore, f.Target),
					Data:       data,
				})
			}
		}

		emit(pipeline.EventToolResult, "classifier", fmt.Sprintf("Classified %d findings (%d filtered as FP). Severity: %d critical, %d high, %d medium",
			findingSet.Summary.TotalFindings, findingSet.Summary.FilteredAsFP,
			findingSet.Summary.BySeverity[pipeline.SeverityCritical],
			findingSet.Summary.BySeverity[pipeline.SeverityHigh],
			findingSet.Summary.BySeverity[pipeline.SeverityMedium]))
	}

	// --- Phase 3: PLAN ---
	if err := sm.BeginPlanning(); err != nil {
		return err
	}

	var attackPlan *pipeline.AttackPlan
	if !budgetStopped() {
		emit(pipeline.EventThought, "orchestrator", "Building attack plan — constructing exploitation chains")

		exploitAgent := exploit.NewExploitAgent(provider)

		if !cc.DryRun && len(findingSet.Findings) > 0 {
			// On transmet la liste des outils reellement autorises par l'executor
			// pour que le planificateur ne propose plus curl/wget/shell brut.
			attackPlan, err = exploitAgent.BuildPlan(ctx, *findingSet, cc.Objective, coordinator.RegisteredToolNames())
			if err != nil {
				emit(pipeline.EventError, "exploit", fmt.Sprintf("Plan construction failed: %s", err))
			} else {
				emit(pipeline.EventToolResult, "exploit", fmt.Sprintf("Built %d attack paths. Top path: %s (%.0f%% estimated success)",
					len(attackPlan.Paths),
					pathName(attackPlan),
					pathProb(attackPlan)*100))
			}
		}
	}

	// --- Phase 4: EXECUTE (if not dry-run) ---
	var execResults []pipeline.ExecutionResult
	if !cc.DryRun && !budgetStopped() && attackPlan != nil && len(attackPlan.Paths) > 0 {
		if err := sm.BeginExecuting(); err != nil {
			return err
		}

		emit(pipeline.EventThought, "orchestrator", "Executing top attack paths")

		executor := exploit.NewExecutor(
			&scope.ScopeDefinition{AllowedDomains: scopeDef.AllowedDomains, AllowedCIDRs: scopeDef.AllowedCIDRs},
			r.cleanup,
			cc.DryRun,
		).WithSafeMode(cc.SafeMode).
			WithAllowedExecutables(coordinator.RegisteredToolNames())

		for _, path := range attackPlan.Paths[:min(3, len(attackPlan.Paths))] {
			for _, step := range path.Steps {
				if step.Command == "" {
					continue
				}
				emit(pipeline.EventStepExecuted, "exploit", fmt.Sprintf("Executing: %s", step.Name))

				result, err := executor.Execute(ctx, step, campaignID)
				if err != nil {
					emit(pipeline.EventError, "exploit", fmt.Sprintf("Step failed: %s", err))
					if result != nil {
						execResults = append(execResults, *result)
					}
					continue
				}
				execResults = append(execResults, *result)

				if result.Success {
					emit(pipeline.EventToolResult, "exploit", fmt.Sprintf("Step succeeded: %s", step.Name))
				} else {
					emit(pipeline.EventToolResult, "exploit", fmt.Sprintf("Step failed: %s", step.Name))
				}
			}
		}
	}

	// --- Phase 5: REPORT ---
	if err := sm.BeginReporting(); err != nil {
		return err
	}

	emit(pipeline.EventThought, "orchestrator", "Generating penetration test report")

	reportAgent := report.NewReportAgent(provider)
	pentestReport, err := reportAgent.Generate(ctx, campaign, findingSet.Findings, attackPlan, execResults)
	if err != nil {
		emit(pipeline.EventError, "report", fmt.Sprintf("Report generation failed: %s", err))
		_ = sm.Fail("report generation failed") // real error is returned below; transition error is not actionable
		return fmt.Errorf("report generation failed: %w", err)
	}

	// Render and save report
	renderer := report.NewRenderer()
	outputDir := cc.OutputDir
	if outputDir == "" {
		outputDir = "./reports"
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		emit(pipeline.EventError, "report", fmt.Sprintf("Failed to create output dir %s: %s", outputDir, err))
	}

	safeName := strings.NewReplacer("://", "_", ":", "_", "/", "_", " ", "_").Replace(campaign.Name)
	reportPath := filepath.Join(outputDir, fmt.Sprintf("%s-%s", safeName, campaignID.String()[:8]))

	// writeReport persists one rendered artifact, surfacing a write failure as an
	// error event (instead of silently claiming success) so lost report output is
	// visible to the operator / dashboard.
	writeReport := func(path, label string, data []byte) {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			emit(pipeline.EventError, "report", fmt.Sprintf("Failed to write %s report %s: %s", label, path, err))
			return
		}
		emit(pipeline.EventToolResult, "report", fmt.Sprintf("%s report: %s", label, path))
	}

	if cc.Format == "all" || cc.Format == "md" || cc.Format == "" {
		md, _ := renderer.ToMarkdown(pentestReport)
		writeReport(reportPath+".md", "Markdown", md)
	}
	if cc.Format == "all" || cc.Format == "json" {
		js, _ := renderer.ToJSON(pentestReport)
		writeReport(reportPath+".json", "JSON", js)
	}
	if cc.Format == "all" || cc.Format == "html" {
		html, _ := renderer.ToHTML(pentestReport)
		writeReport(reportPath+".html", "HTML", html)
	}
	if cc.Format == "all" || cc.Format == "sarif" {
		if sarif, err := renderer.ToSARIF(pentestReport); err == nil {
			writeReport(reportPath+".sarif", "SARIF", sarif)
		}
	}
	if cc.Format == "all" || cc.Format == "snapshot" {
		// The armur-contracts AssessmentSnapshot — the cross-product wire form the
		// rest of the suite (Akira's graph, Engira's cases) consumes directly,
		// instead of re-parsing our markdown/SARIF.
		g := attackgraph.BuildFromFindings(findingSet.Findings, cc.Objective)
		if env, err := suite.SnapshotEnvelope(g, cc.Objective, "", ""); err == nil {
			if b, err := json.MarshalIndent(env, "", "  "); err == nil {
				writeReport(reportPath+"-snapshot.json", "AssessmentSnapshot", b)
			}
		}
	}

	// Complete
	if err := sm.Complete(); err != nil {
		emit(pipeline.EventError, "orchestrator", fmt.Sprintf("Failed to mark campaign complete: %s", err))
	}

	// Final cost summary, mirroring the swarm path's footer (swarm_runner.go)
	// so both paths close with the same spend visibility.
	u, spent := meter.Snapshot()
	emit(pipeline.EventMilestone, "cost",
		fmt.Sprintf("total spent $%.3f  (input %d, cached %d, output %d)",
			spent, u.InputTokens, u.CacheReadInputTokens, u.OutputTokens))

	elapsed := time.Since(start).Round(time.Second)
	emit(pipeline.EventMilestone, "orchestrator", fmt.Sprintf(
		"Campaign complete in %s. %d findings (%d critical, %d high). Risk: %s. Report: %s",
		elapsed, len(findingSet.Findings),
		findingSet.Summary.BySeverity[pipeline.SeverityCritical],
		findingSet.Summary.BySeverity[pipeline.SeverityHigh],
		pentestReport.RiskSummary.OverallRisk,
		reportPath))

	// Save learned patterns to memory, then persist to disk so they survive to
	// the next campaign (MEM-1 — recall happens in RunSwarm/NewRunner).
	patterns := memory.ExtractPatterns(surface, findingSet.Findings)
	for _, p := range patterns {
		r.memoryStore.Remember(p)
	}
	_ = r.memoryStore.Persist(memory.DefaultPath())

	return nil
}

// --- Helpers ---

func buildScope(scopes, excludes []string, allowedPorts []int) (*scope.ScopeDefinition, error) {
	def := &scope.ScopeDefinition{AllowedPorts: allowedPorts}
	// Exclusions are checked first by the validator; normalise bare IPs to a
	// single-host CIDR the same way allowed entries are.
	for _, s := range excludes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		def.ExcludedCIDRs = append(def.ExcludedCIDRs, s)
	}
	for _, s := range scopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		// If it contains a /, treat as CIDR.
		if strings.Contains(s, "/") {
			def.AllowedCIDRs = append(def.AllowedCIDRs, s)
			continue
		}
		// A bare IP (no mask) is a host, not a domain. Scope validation
		// checks IP targets against AllowedCIDRs only, so a bare IP filed
		// under AllowedDomains is judged out-of-scope and every tool skips
		// the target — recon returns 0 findings. Normalise it to a
		// single-host CIDR (/32 for IPv4, /128 for IPv6).
		if ip := net.ParseIP(s); ip != nil {
			if ip.To4() != nil {
				def.AllowedCIDRs = append(def.AllowedCIDRs, s+"/32")
			} else {
				def.AllowedCIDRs = append(def.AllowedCIDRs, s+"/128")
			}
			continue
		}
		def.AllowedDomains = append(def.AllowedDomains, s)
	}
	if len(def.AllowedCIDRs) == 0 && len(def.AllowedDomains) == 0 {
		return nil, fmt.Errorf("scope must contain at least one domain or CIDR")
	}
	return def, nil
}

func extractRawFindings(surface *pipeline.AttackSurface, campaignID uuid.UUID) []pipeline.RawFinding {
	var findings []pipeline.RawFinding

	for _, host := range surface.Hosts {
		for _, port := range host.OpenPorts {
			svc := host.Services[port]
			detail := fmt.Sprintf("Port %d open", port)
			if svc.Name != "" {
				detail = fmt.Sprintf("Port %d open — %s %s", port, svc.Name, svc.Version)
			}
			findings = append(findings, pipeline.RawFinding{
				ID:           uuid.New(),
				CampaignID:   campaignID,
				Source:       "naabu",
				Type:         "open_port",
				Target:       host.IP,
				Detail:       detail,
				DiscoveredAt: time.Now(),
			})
		}
	}

	for _, ep := range surface.Endpoints {
		if ep.Interesting {
			findings = append(findings, pipeline.RawFinding{
				ID:           uuid.New(),
				CampaignID:   campaignID,
				Source:       "katana",
				Type:         "interesting_endpoint",
				Target:       ep.URL,
				Detail:       fmt.Sprintf("Interesting endpoint: %s (%s) — %s", ep.URL, ep.Method, ep.Notes),
				DiscoveredAt: time.Now(),
			})
		}
	}

	for tech, version := range surface.Technologies {
		findings = append(findings, pipeline.RawFinding{
			ID:           uuid.New(),
			CampaignID:   campaignID,
			Source:       "httpx",
			Type:         "technology",
			Target:       surface.Target,
			Detail:       fmt.Sprintf("Technology detected: %s %s", tech, version),
			DiscoveredAt: time.Now(),
		})
	}

	return findings
}

func pathName(plan *pipeline.AttackPlan) string {
	if len(plan.Paths) > 0 {
		return plan.Paths[0].Name
	}
	return "none"
}

func pathProb(plan *pipeline.AttackPlan) float64 {
	if len(plan.Paths) > 0 {
		return plan.Paths[0].EstimatedSuccessProbability
	}
	return 0
}

// Ensure json import is used (for future DB persistence)
var _ = json.Marshal
