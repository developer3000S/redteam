package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/audit"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/config"
	livedash "github.com/Armur-Ai/Pentest-Swarm-AI/internal/dashboard"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/engine"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/jev"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/keychain"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/llm"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/session"
)

// preStartedDashboard, when non-nil, is a live dashboard the interactive
// launcher (`pentestswarm run`) started up front so localhost:7777 is
// available while the user is still picking options. runScan reuses it
// instead of starting a second server, then consumes it (sets it back to nil).
var preStartedDashboard *livedash.Server

var scanCmd = &cobra.Command{
	Use:   "scan <target>",
	Short: "Launch the swarm against a target",
	Long:  `Deploys the AI agent swarm to autonomously pentest the specified target.`,
	Args:  cobra.RangeArgs(0, 1),
	Example: `  pentestswarm scan example.com --scope example.com
  pentestswarm scan 10.0.0.0/24 --scope 10.0.0.0/24 --objective "find RCE"
  pentestswarm scan example.com --scope example.com --mode bugbounty --follow
  pentestswarm scan --lab --swarm --follow   # watch it work a bundled, legal target`,
	RunE: runScan,
}

// runScan is the scan entrypoint. When --targets lists more than one target it
// runs them as a SEQUENTIAL BATCH — one self-contained campaign per target with
// its own per-target report dir — and prints a combined roll-up. Otherwise it
// runs a single campaign. The single-campaign body is runScanOne.
func runScan(cmd *cobra.Command, args []string) error {
	lab, _ := cmd.Flags().GetBool("lab")
	demo, _ := cmd.Flags().GetBool("demo")
	batchTargets := resolveTargetsList(cmd)
	if len(batchTargets) > 0 && !lab && !demo {
		return runScanBatch(cmd, batchTargets)
	}
	return runScanOne(cmd, args, "", false)
}

// runScanOne runs a single campaign. forcedTarget (non-empty in batch mode)
// overrides target/scope resolution; batch disables the full-screen TUI and
// routes output into a per-target report dir.
func runScanOne(cmd *cobra.Command, args []string, forcedTarget string, batch bool) error {
	lab, _ := cmd.Flags().GetBool("lab")
	demo, _ := cmd.Flags().GetBool("demo")

	// A scan needs exactly one target argument — validate up front so the
	// message is "you forgot the target", not a later config error. --lab,
	// --demo, and batch (forcedTarget) supply their own target, so they're exempt.
	if forcedTarget == "" && !lab && !demo && len(args) != 1 {
		return fmt.Errorf("scan needs a target.\n  Try:   %s\n  Or watch it work a bundled, legal practice target:   %s",
			colorCyan("pentestswarm scan example.com --scope example.com"),
			colorCyan("pentestswarm scan --lab"))
	}

	// target + scopeStr are resolved after the pre-flight checks below:
	// from --lab (a bundled local target) or from the CLI argument.
	var target, scopeStr string

	objective, _ := cmd.Flags().GetString("objective")
	contextDir, _ := cmd.Flags().GetString("context")
	discoveryBundle, _ := cmd.Flags().GetString("discovery")
	excludeStr, _ := cmd.Flags().GetString("exclude")
	allowPortsStr, _ := cmd.Flags().GetString("allow-ports")
	maxRPS, _ := cmd.Flags().GetFloat64("max-rps")
	mode, _ := cmd.Flags().GetString("mode")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	follow, _ := cmd.Flags().GetBool("follow")
	format, _ := cmd.Flags().GetString("format")
	output, _ := cmd.Flags().GetString("output")
	providerOverride, _ := cmd.Flags().GetString("provider")
	modelOverride, _ := cmd.Flags().GetString("model")
	awsProfile, _ := cmd.Flags().GetString("aws-profile")
	awsRegion, _ := cmd.Flags().GetString("aws-region")
	explorationBias, _ := cmd.Flags().GetString("exploration-bias")
	publishUnverified, _ := cmd.Flags().GetBool("publish-unverified")
	assist, _ := cmd.Flags().GetBool("assist")
	estimate, _ := cmd.Flags().GetBool("estimate")
	safeMode, _ := cmd.Flags().GetBool("safe-mode")
	verifyPoC, _ := cmd.Flags().GetBool("verify-poc")
	verifyOracles, _ := cmd.Flags().GetBool("verify")
	useBrowser, _ := cmd.Flags().GetBool("browser")
	authRawHeaders, _ := cmd.Flags().GetStringArray("header")
	authCookie, _ := cmd.Flags().GetString("cookie")
	authToken, _ := cmd.Flags().GetString("auth")
	authHeaders := session.ParseHeaders(authRawHeaders, authCookie, authToken)
	targetClass, _ := cmd.Flags().GetString("target-class")
	nucleiSeverityStr, _ := cmd.Flags().GetString("nuclei-severity")
	activeScan, _ := cmd.Flags().GetBool("active-scan")
	jevOn, _ := cmd.Flags().GetBool("jev")
	jevAdaptive, _ := cmd.Flags().GetBool("jev-adaptive")
	// Jev key: env first (TYPESAFE_API_KEY), then --jev-key.
	jevKey := os.Getenv("TYPESAFE_API_KEY")
	if k, _ := cmd.Flags().GetString("jev-key"); k != "" {
		jevKey = k
	}

	// Mode shapes the campaign: it steers the objective the swarm pursues and,
	// for ASM, disables active exploitation (surface mapping only). A custom
	// --objective always wins; mode only fills in the default.
	objective, activeScan = applyMode(mode, objective, activeScan, cmd.Flags().Changed("active-scan"))

	// --estimate short-circuits everything: print expected cost and exit
	// without touching the network. Fires before config validation so it
	// works even without an API key.
	if estimate {
		modelName := "claude-sonnet-4-6"
		if cfg, err := config.Load(cfgFile); err == nil && cfg.Orchestrator.Model != "" {
			modelName = cfg.Orchestrator.Model
		}
		if modelOverride != "" {
			modelName = modelOverride
		}
		lo, hi := llm.PricingFor(modelName).EstimateUSD(targetClass)
		fmt.Println()
		fmt.Printf("  %s target class: %s\n", colorCyan("[estimate]"), fallback(targetClass, "medium"))
		fmt.Printf("  %s model:        %s\n", colorCyan("[estimate]"), modelName)
		fmt.Printf("  %s expected LLM spend: %s\n", colorCyan("[estimate]"),
			colorBold(fmt.Sprintf("$%.2f – $%.2f", lo, hi)))
		fmt.Println(colorDim("  (No packets sent. Remove --estimate to run the scan.)"))
		return nil
	}

	// Load config
	cfg, err := config.Load(cfgFile)
	if err != nil {
		// 4.8.3: every error message must end with a next-step. A bare
		// "loading config: ..." leaves the researcher guessing.
		return fmt.Errorf("loading config: %w\n  Fix: run %s to write a fresh config",
			err, colorCyan("pentestswarm init"))
	}

	// Flag overrides land on the loaded config so preflight and the runner
	// (which reads cfg.Orchestrator) see the same provider, model, and
	// AWS profile. For Bedrock the model comes from --model or config.
	if providerOverride != "" {
		cfg.Orchestrator.Provider = providerOverride
	}
	if modelOverride != "" {
		cfg.Orchestrator.Model = modelOverride
	}
	if awsProfile != "" {
		cfg.Orchestrator.AWSProfile = awsProfile
	}
	if awsRegion != "" {
		cfg.Orchestrator.Region = awsRegion
	}
	effectiveProvider := cfg.Orchestrator.Provider

	// --demo replays a canned crAPI campaign entirely offline (no network, no
	// LLM, no key). Skip API-key resolution/prompting and target/scope
	// requirements — nothing here reaches out.
	demoTarget, _ := cmd.Flags().GetString("demo-target")
	if demo {
		if !engine.DemoScenarioExists(demoTarget) {
			demoTarget = "crapi" // default / fallback for an unknown key
		}
		// Just the app name — the dashboard/TUI show the target verbatim, and the
		// presenter says "this is an offline demo" out loud, so no "(offline)" tag.
		target = engine.DemoScenarioDisplay(demoTarget)
		scopeStr = "127.0.0.1/32,localhost"
	} else {
		// Resolve the API key: env first (CI-friendly), then OS keychain
		// (the path 'pentestswarm init' writes to), with config.yaml as the
		// last-resort fallback so old setups keep working.
		if cfg.Orchestrator.APIKey == "" {
			if key := os.Getenv("PENTESTSWARM_ORCHESTRATOR_API_KEY"); key != "" {
				cfg.Orchestrator.APIKey = key
			} else if key := os.Getenv("ANTHROPIC_API_KEY"); key != "" {
				cfg.Orchestrator.APIKey = key
			} else if key, err := keychain.Get(keychain.KeyClaudeAPI); err == nil && key != "" {
				cfg.Orchestrator.APIKey = key
			}
		}

		// First-run bootstrap: in an interactive terminal, prompt once instead
		// of failing. A researcher who just installed the tool deserves a
		// chance to paste their key without re-reading the docs.
		if cfg.Orchestrator.APIKey == "" && providerNeedsKey(effectiveProvider) {
			if !quiet && term.IsTerminal(int(os.Stdin.Fd())) {
				if key := promptForAPIKeyOnce(effectiveProvider); key != "" {
					cfg.Orchestrator.APIKey = key
				}
			}
		}

		if cfg.Orchestrator.APIKey == "" && providerNeedsKey(effectiveProvider) {
			return errors.New("no API key configured for provider '" + effectiveProvider + "'.\n" +
				"  Fix one of these, then re-run:\n" +
				"    1) " + colorCyan("pentestswarm init") + "   (one-shot interactive setup)\n" +
				"    2) " + colorCyan("export PENTESTSWARM_ORCHESTRATOR_API_KEY=…") + "\n" +
				"    3) " + colorCyan("pentestswarm run") + "   (interactive launcher — pick the provider and paste the key)")
		}
	}

	// Provider preflight: verify the LLM provider is reachable and the key is
	// accepted BEFORE the swarm starts. Otherwise a wrong-provider / bad key
	// makes every agent flail with 401s while the run appears to "work"; here
	// it fails fast with one clear authentication error. One tiny request; no
	// findings, no budget spend.
	if !demo {
		orchCfg := cfg.Orchestrator
		if p, perr := llm.NewProvider(orchCfg); perr == nil {
			hctx, hcancel := context.WithTimeout(context.Background(), 25*time.Second)
			herr := p.HealthCheck(hctx)
			hcancel()
			if herr != nil {
				return fmt.Errorf("provider check failed for '%s': %w\n  %s\n  %s",
					orchCfg.Provider, herr,
					colorCyan("Fix the key / provider and re-run — 'pentestswarm run' lets you re-enter it."),
					colorDim("(Preflight makes one tiny request so a bad key fails here, not mid-scan.)"))
			}
		}
	}

	// Jev preflight: --jev (false-positive filter) and --jev-adaptive (adaptive
	// attack-path scoring) both need a TypeSafe key; verify it works now so
	// neither silently no-ops (or fails) mid-run.
	if (jevOn || jevAdaptive) && !demo {
		which := "--jev"
		if jevAdaptive && !jevOn {
			which = "--jev-adaptive"
		}
		if jevKey == "" {
			return errors.New(which + " needs a TypeSafe API key.\n" +
				"  Set " + colorCyan("TYPESAFE_API_KEY") + " or pass " + colorCyan("--jev-key <key>") + " (get one at https://typesafe.ai).")
		}
		hctx, hcancel := context.WithTimeout(context.Background(), 20*time.Second)
		herr := jev.New(jevKey).HealthCheck(hctx)
		hcancel()
		if herr != nil {
			return fmt.Errorf("jev check failed: %w\n  %s", herr,
				colorCyan("Fix the TypeSafe key (TYPESAFE_API_KEY / --jev-key) or drop "+which+"."))
		}
	}

	// Resolve target + scope. --lab spins up a bundled, intentionally-
	// vulnerable app (OWASP Juice Shop) on localhost and points the swarm
	// at it — a legal, zero-setup way to watch the swarm actually find
	// something. Otherwise the target is the CLI argument.
	switch {
	case forcedTarget != "":
		// Batch mode: this target comes from --targets; scope defaults to it.
		target = forcedTarget
		scopeStr, _ = cmd.Flags().GetString("scope")
		if scopeStr == "" {
			scopeStr = target
		}
	case demo:
		// target/scope already set above; nothing to resolve.
	case lab:
		labTargetName, _ := cmd.Flags().GetString("lab-target")
		profile, profErr := resolveLabProfile(labTargetName)
		if profErr != nil {
			return profErr
		}
		t, s, teardown, labErr := startLab(profile, quiet)
		if labErr != nil {
			return labErr
		}
		defer teardown()
		target, scopeStr = t, s
	default:
		if len(args) != 1 {
			return fmt.Errorf("scan needs a target.\n  Try:   %s\n  Or watch it work a bundled, legal practice target:   %s",
				colorCyan("pentestswarm scan example.com --scope example.com"),
				colorCyan("pentestswarm scan --lab"))
		}
		target = args[0]
		scopeStr, _ = cmd.Flags().GetString("scope")
		if scopeStr == "" {
			// Phase 4.8.5: default scope to the target itself when --scope is
			// omitted — the most common first-run failure. Single-target scope
			// is conservative (won't reach a sibling domain), so it's safe.
			scopeStr = target
			if !quiet {
				fmt.Printf("  %s no --scope set, defaulting to %s\n", colorDim("[scope]"), colorBold(target))
			}
		}
	}

	// Print banner
	if !quiet {
		printBanner()
		fmt.Println()
		fmt.Printf("  Target:     %s\n", colorBold(target))
		fmt.Printf("  Scope:      %s\n", scopeStr)
		fmt.Printf("  Objective:  %s\n", objective)
		fmt.Printf("  Mode:       %s %s\n", mode, colorDim("— "+modeSummary(mode)))
		if contextDir != "" && !demo {
			fmt.Printf("  Context:    %s %s\n", contextDir, colorDim("— parsed and seeded into the swarm (recon/httpx/nuclei/nmap + text)"))
		}
		if discoveryBundle != "" && !demo {
			fmt.Printf("  Discovery:  %s %s\n", discoveryBundle, colorDim("— Hayagriva bundle; endpoints warm-start the swarm"))
		}
		fmt.Printf("  Provider:   %s\n", providerOrDefault(providerOverride, cfg.Orchestrator.Provider))
		if cfg.Orchestrator.Model != "" {
			fmt.Printf("  Model:      %s\n", cfg.Orchestrator.Model)
		}
		if dryRun {
			fmt.Printf("  %s\n", colorYellow("DRY RUN — no exploitation commands will execute"))
		}
		fmt.Println()
		fmt.Println(colorDim("─────────────────────────────────────────────────────"))
		fmt.Println()
	}

	// Authorization gate — before any attack traffic reaches a real target, the
	// operator must affirm (once) they're authorized and accept the Responsible
	// Use terms. Exempt for --lab/--demo (legal by construction) and --dry-run
	// (no traffic); fails closed in non-interactive sessions.
	if err := ensureAuthorized(cmd, target, scopeStr, demo, lab, dryRun); err != nil {
		return err
	}

	// In a batch, each target's report goes to its own sub-directory so they
	// don't clobber each other.
	outDir := output
	if batch {
		outDir = filepath.Join(output, sanitizeTargetDir(target))
	}

	// Setup context with signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\n" + colorRed("Emergency stop — shutting down swarm..."))
		cancel()
	}()

	// Build campaign config. publishThreshold is the verified-PoC gate:
	// default 0.5 ('bugbounty' — only confirmed findings ship), 0.1 when
	// --publish-unverified is set ('aggressive' — suspected-but-not-
	// reproduced findings included with a warning).
	publishThreshold := 0.5
	if publishUnverified {
		publishThreshold = 0.1
	}
	// Spend cap + killswitch. --budget is a hard per-run USD limit; the run
	// winds down gracefully the moment cumulative LLM spend reaches it (both
	// the swarm and the default sequential runner), so an autonomous run can't
	// quietly burn hundreds of dollars. stopCh is a manual killswitch the web
	// dashboard's Stop button closes.
	maxCostUSD, _ := cmd.Flags().GetFloat64("budget")
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	triggerStop := func() { stopOnce.Do(func() { close(stopCh) }) }

	cc := engine.CampaignConfig{
		Target:           target,
		Scope:            strings.Split(scopeStr, ","),
		Objective:        objective,
		Mode:             mode,
		DryRun:           dryRun,
		OutputDir:        outDir,
		Format:           format,
		Provider:         providerOverride,
		PublishThreshold: publishThreshold,
		ExplorationBias:  explorationBias,
		Assist:           assist,
		SafeMode:         safeMode,
		NucleiSeverity:   splitCSV(nucleiSeverityStr),
		ActiveScan:       activeScan,
		VerifyPoC:        verifyPoC,
		VerifyOracles:    verifyOracles,
		Browser:          useBrowser,
		AuthHeaders:      authHeaders,
		MaxCostUSD:       maxCostUSD,
		StopRequested:    stopCh,
		JevEnabled:       jevOn && !demo,
		JevAPIKey:        jevKey,
		JevAdaptive:      jevAdaptive && !demo,
		DemoTarget:       demoTarget,
		Context:          contextDir,
		DiscoveryBundle:  discoveryBundle,
		ExcludeScope:     splitCSV(excludeStr),
		AllowedPorts:     parsePorts(allowPortsStr),
		MaxRPS:           maxRPS,
	}

	// Live dashboard: a self-contained localhost web view of the swarm. It
	// runs alongside the terminal output (which is unchanged), so the operator
	// can open a browser and watch agents activate, findings get graded, and
	// the report assemble in real time. Local-only, no external dependencies.
	useSwarm, _ := cmd.Flags().GetBool("swarm")
	dashOn, _ := cmd.Flags().GetBool("dashboard")
	tuiMode, _ := cmd.Flags().GetBool("tui")
	// Demo replay is a swarm-shaped event stream, so it needs the swarm code
	// path (dashboard + TUI wiring) regardless of the --swarm flag.
	if demo {
		useSwarm = true
	}
	// The full-screen TUI owns the terminal's *rendering*, but the web
	// dashboard is just a background HTTP server — the two coexist. So the TUI
	// and the web dashboard both run when selected; only a real terminal and a
	// real run engage the TUI.
	tuiMode = tuiMode && !dryRun && !batch && term.IsTerminal(int(os.Stdin.Fd()))
	var dash *livedash.Server
	if useSwarm && dashOn && !dryRun {
		if preStartedDashboard != nil {
			// The interactive launcher already started the dashboard so
			// localhost:7777 was live while the user picked options. Reuse it
			// and just fill in the campaign metadata now that we know it.
			dash = preStartedDashboard
			preStartedDashboard = nil
			dash.Publish(livedash.Event{Kind: "meta", Detail: target, Title: objective, Agent: mode})
			dash.PublishStatus("running")
			dash.OnStop(triggerStop)
		} else {
			dash = livedash.New(outDir)
			if url, derr := dash.Start(); derr == nil {
				dash.OnStop(triggerStop)
				dash.Publish(livedash.Event{Kind: "meta", Detail: target, Title: objective, Agent: mode})
				if !quiet {
					fmt.Printf("\n  %s  %s\n", colorBold("Live dashboard →"), colorCyan(url))
					// Be explicit when the preferred port was busy so the user
					// isn't confused about why it's not on :7777.
					if !strings.Contains(url, ":7777") {
						fmt.Printf("  %s\n", colorDim(":7777 was busy — using the port above instead."))
					}
				}
			} else {
				// All candidate ports were busy. Don't fail the run — say so and
				// carry on with terminal output only.
				dash = nil
				if !quiet {
					fmt.Printf("\n  %s %s\n", colorYellow("[note]"),
						colorDim("couldn't start the live dashboard (ports busy) — continuing with terminal output."))
				}
			}
		}
	}

	// Event handler for live output (terminal + optional dashboard). Always
	// installed (even when --quiet and not --follow) so findingsCount below
	// is accurate regardless of what gets printed — the exit code needs to
	// reflect reality even in scripted/quiet runs.
	// TRACE-1: append-only audit trail of every action, per campaign
	// (<output>/audit.jsonl). Skip the offline demo (it's a replay, not an
	// engagement). Never fatal — a nil Log no-ops.
	var auditLog *audit.Log
	if !demo {
		auditLog, _ = audit.Open(outDir, target, scopeStr, objective)
		defer auditLog.Close()
	}

	findingsCount := 0
	onEvent := func(event pipeline.CampaignEvent) {
		if event.EventType == pipeline.EventFindingDiscovered {
			findingsCount++
		}
		auditLog.Record(event)
		if follow || !quiet {
			printEvent(event)
		}
		if dash != nil {
			publishToDashboard(dash, event)
		}
	}

	// Run the campaign
	var runnerOpts []engine.Option
	if strict, _ := cmd.Flags().GetBool("strict"); strict {
		runnerOpts = append(runnerOpts, engine.WithStrictLLM())
	}
	if assist {
		runnerOpts = append(runnerOpts, engine.WithAssistConfirmer(assistConfirm))
	}
	runner := engine.NewRunner(cfg, runnerOpts...)
	run := runner.Run
	if useSwarm {
		run = runner.RunSwarm
	}
	// --demo swaps in the offline replay in place of a real run; the dashboard
	// + TUI wiring below is identical, so both light up as if it were live.
	if demo {
		run = engine.RunDemoReplay
	}

	// Full-screen TUI live view: the Bubble Tea dashboard owns the terminal,
	// the swarm runs in a goroutine and streams events into it, and the user
	// quits with q (or Ctrl-C / s to stop). Replaces the scrolling output.
	if tuiMode {
		// The terminal shows the charted TUI; the web dashboard (if enabled)
		// keeps serving in the background and is fed the same events.
		return runCampaignTUI(ctx, cancel, run, cc, target, objective, dash, &ExitCode)
	}

	if err := run(ctx, cc, onEvent); err != nil {
		if dash != nil {
			dash.Stop()
		}
		if ctx.Err() != nil {
			fmt.Println(colorRed("\nCampaign aborted by user."))
			return nil
		}
		return fmt.Errorf("campaign failed: %w\n  Next: re-run with %s to abort on first error and surface the root cause",
			err, colorCyan("--strict"))
	}

	if !quiet {
		fmt.Println()
		fmt.Println(colorGreen("Campaign complete."))
	}

	// Keep the dashboard alive after the run so the operator can explore the
	// final graded report in the browser. Exits cleanly on Ctrl-C.
	if dash != nil {
		dash.PublishStatus("complete")
		if !quiet {
			fmt.Printf("\n  %s  %s   %s\n",
				colorBold("Dashboard live →"), colorCyan(dash.URL()), colorDim("(Ctrl-C to exit)"))
		}
		<-ctx.Done()
		dash.Stop()
	}

	// Meaningful exit code for scripting/CI: 0 = completed clean, 1 =
	// completed but the swarm reported findings, 2 = error (handled by the
	// `return err` paths above, via Execute() in root.go). findingsCount is
	// tallied from the same EventFindingDiscovered stream the dashboard and
	// terminal output already consume, so this doesn't reach into the engine.
	if findingsCount > 0 {
		ExitCode = 1
	}

	return nil
}

// publishToDashboard maps a campaign event onto the dashboard's live stream:
// graded findings, running LLM spend, and the color-coded activity feed.
func publishToDashboard(dash *livedash.Server, e pipeline.CampaignEvent) {
	if e.EventType == pipeline.EventFindingDiscovered && len(e.Data) > 0 {
		var d struct {
			Severity    string  `json:"severity"`
			Title       string  `json:"title"`
			Category    string  `json:"category"`
			Cvss        float64 `json:"cvss"`
			Confidence  string  `json:"confidence"`
			Description string  `json:"description"`
			Verified    bool    `json:"verified"`
			VerifiedBy  string  `json:"verified_by"`
		}
		if json.Unmarshal(e.Data, &d) == nil && d.Title != "" {
			dash.PublishFinding(livedash.Event{
				Severity: d.Severity, Title: d.Title, Category: d.Category,
				Cvss: d.Cvss, Confidence: d.Confidence, Description: d.Description,
				Verified: d.Verified, VerifiedBy: d.VerifiedBy,
			})
			return
		}
	}
	if e.EventType == pipeline.EventEndpointDiscovered {
		dash.Publish(livedash.Event{Kind: "endpoint", Detail: e.Detail})
		return
	}
	if e.EventType == pipeline.EventChainStarted {
		var d struct {
			ID          string               `json:"id"`
			Name        string               `json:"name"`
			Steps       []livedash.ChainStep `json:"steps"`
			Reasoning   string               `json:"reasoning"`
			Description string               `json:"description"`
		}
		if json.Unmarshal(e.Data, &d) == nil {
			dash.Publish(livedash.Event{Kind: "chain", ChainID: d.ID, ChainName: d.Name, Steps: d.Steps, Reasoning: d.Reasoning, Description: d.Description})
		}
		return
	}
	if e.EventType == pipeline.EventProbe {
		// One BOLA probe work-unit — the exploit phase fanning out. Parse the
		// {"target","ok"} payload so the dashboard can spawn a mesh worker node.
		target, ok := e.Detail, false
		var d struct {
			Target string `json:"target"`
			Ok     bool   `json:"ok"`
		}
		if len(e.Data) > 0 && json.Unmarshal(e.Data, &d) == nil {
			if d.Target != "" {
				target = d.Target
			}
			ok = d.Ok
		}
		dash.Publish(livedash.Event{Kind: "probe", Detail: target, Ok: ok})
		return
	}
	if e.EventType == pipeline.EventChainStep {
		var d struct {
			ChainID string `json:"chain_id"`
			Step    string `json:"step"`
			Success bool   `json:"success"`
			Proof   string `json:"proof"`
		}
		if json.Unmarshal(e.Data, &d) == nil {
			dash.Publish(livedash.Event{Kind: "chainstep", ChainID: d.ChainID, Step: d.Step, Ok: d.Success, Proof: d.Proof})
		}
		return
	}
	if e.AgentName == "cost" {
		dash.Publish(livedash.Event{Kind: "spend", Detail: e.Detail})
		return
	}
	dash.Publish(livedash.Event{
		Kind:   "log",
		Ts:     e.Timestamp.Format("15:04:05"),
		Type:   string(e.EventType),
		Agent:  e.AgentName,
		Detail: e.Detail,
	})
	if e.EventType == pipeline.EventMilestone && strings.Contains(strings.ToLower(e.Detail), "complete") {
		dash.PublishStatus("complete")
	}
}

func printEvent(event pipeline.CampaignEvent) {
	ts := event.Timestamp.Format("15:04:05")

	switch event.EventType {
	case pipeline.EventThought:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorCyan("[think]"), event.Detail)
	case pipeline.EventToolCall:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorYellow("[>>]"), event.Detail)
	case pipeline.EventToolResult:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorGreen("[<<]"), event.Detail)
	case pipeline.EventFindingDiscovered:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorRed("[!]"), event.Detail)
	case pipeline.EventEndpointDiscovered:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorDim("[surface]"), colorDim(event.Detail))
	case pipeline.EventChainStarted, pipeline.EventChainStep, pipeline.EventProbe:
		// Dashboard/TUI-only telemetry — the chain's steps already surface as
		// tool-call/result lines in the terminal, and probes are a high-volume
		// fan-out best shown as the live mesh, so don't spam the scroll feed.
	case pipeline.EventStateChange:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorMagenta("[*]"), event.Detail)
	case pipeline.EventStepExecuted:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorYellow("[>]"), event.Detail)
	case pipeline.EventError:
		fmt.Printf("  %s %s %s\n", colorDim(ts), colorRed("[ERR]"), event.Detail)
	case pipeline.EventMilestone:
		fmt.Printf("\n  %s %s\n", colorGreen("[DONE]"), colorBold(event.Detail))
	default:
		fmt.Printf("  %s [%s] %s\n", colorDim(ts), event.EventType, event.Detail)
	}
}

func printBanner() {
	// "SWARM" block wordmark, painted top-to-bottom in an amber gradient
	// (bright crest → deep ember) that matches banner/hero.svg.
	lines := []string{
		"  ██████  ██     ██  █████  ██████  ███    ███",
		"  ██      ██     ██ ██   ██ ██   ██ ████  ████",
		"  ███████ ██  █  ██ ███████ ██████  ██ ████ ██",
		"       ██ ██ ███ ██ ██   ██ ██   ██ ██  ██  ██",
		"  ███████  ███ ███  ██   ██ ██   ██ ██      ██",
	}
	shades := []string{
		"38;2;255;213;128", // crest
		"38;2;245;166;35",  // amber
		"38;2;245;166;35",  // amber
		"38;2;214;140;36",  // ember
		"38;2;153;96;29",   // deep ember
	}
	fmt.Println()
	for i, ln := range lines {
		fmt.Printf("\033[%sm%s\033[0m\n", shades[i], ln)
	}
	fmt.Println("  " + colorMuted("PENTEST") + "  " + colorAmber("SWARM") + "  " + colorMuted("AI") +
		colorMuted("   ·   swarms of agents, one mission"))
}

func colorBold(s string) string    { return "\033[1m" + s + "\033[0m" }
func colorDim(s string) string     { return "\033[2m" + s + "\033[0m" }
func colorRed(s string) string     { return "\033[31m" + s + "\033[0m" }
func colorGreen(s string) string   { return "\033[32m" + s + "\033[0m" }
func colorYellow(s string) string  { return "\033[33m" + s + "\033[0m" }
func colorCyan(s string) string    { return "\033[36m" + s + "\033[0m" }
func colorMagenta(s string) string { return "\033[35m" + s + "\033[0m" }

// Brand truecolor (24-bit) accents — exact tokens from banner/hero.svg,
// so the terminal output matches the README identity regardless of the
// viewer's terminal theme.
func colorAmber(s string) string { return "\033[38;2;245;166;35m" + s + "\033[0m" }
func colorMuted(s string) string { return "\033[38;2;138;147;166m" + s + "\033[0m" }

func providerOrDefault(override, def string) string {
	if override != "" {
		return override
	}
	return def
}

func fallback(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// splitCSV splits a comma-separated flag value into a trimmed, non-empty
// slice. Returns nil for an empty string so downstream code can treat "unset"
// distinctly from an explicit list.
func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parsePorts parses a comma-separated port list ("80,443,8080") into ints,
// skipping anything that isn't a valid 1–65535 port.
func parsePorts(s string) []int {
	var out []int
	for _, part := range splitCSV(s) {
		if n, err := strconv.Atoi(part); err == nil && n > 0 && n <= 65535 {
			out = append(out, n)
		}
	}
	return out
}

// resolveTargetsList reads --targets: a comma-separated list, or a path to a
// file with one target per line (# comments and blank lines ignored). Returns
// nil when unset.
func resolveTargetsList(cmd *cobra.Command) []string {
	v, _ := cmd.Flags().GetString("targets")
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	if fi, err := os.Stat(v); err == nil && !fi.IsDir() {
		if b, err := os.ReadFile(v); err == nil {
			var out []string
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				out = append(out, line)
			}
			return out
		}
	}
	return splitCSV(v)
}

// sanitizeTargetDir turns a target into a filesystem-safe directory name for a
// batch's per-target report folder.
func sanitizeTargetDir(target string) string {
	s := target
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = "target"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// runScanBatch runs each target as its own sequential, self-contained campaign
// (each with its own per-target report dir) and prints a combined roll-up. The
// web dashboard + full-screen TUI are off in batch mode (terminal output + the
// per-target reports); one target's failure doesn't abort the rest.
func runScanBatch(cmd *cobra.Command, targets []string) error {
	_ = cmd.Flags().Set("dashboard", "false")
	output, _ := cmd.Flags().GetString("output")
	n := len(targets)
	if !quiet {
		fmt.Printf("\n  %s %d targets — sequential batch\n", colorBold("▶ BATCH"), n)
	}
	type result struct {
		target string
		err    error
	}
	var results []result
	for i, t := range targets {
		if !quiet {
			fmt.Printf("\n  %s [%d/%d] %s\n", colorCyan("────"), i+1, n, colorBold(t))
		}
		results = append(results, result{t, runScanOne(cmd, nil, t, true)})
	}
	fail := 0
	fmt.Printf("\n  %s\n", colorBold("BATCH ROLL-UP"))
	for _, r := range results {
		status := "done"
		if r.err != nil {
			status = colorRed("failed: " + r.err.Error())
			fail++
		}
		fmt.Printf("  · %s — %s\n", r.target, status)
	}
	fmt.Printf("  %s\n", colorDim(fmt.Sprintf("%d/%d completed · per-target reports under %s/<target>/",
		n-fail, n, strings.TrimRight(output, "/"))))
	if n > 0 && fail == n {
		return fmt.Errorf("all %d targets failed", n)
	}
	return nil
}

// promptForAPIKeyOnce is the first-run escape hatch: if a researcher runs
// 'pentestswarm scan …' before 'pentestswarm init', offer them one prompt
// to paste a key and (optionally) stash it in the keychain so future runs
// don't ask again. Ctrl-C or an empty line skips without writing anything.
// providerNeedsKey reports whether a provider authenticates with an API key
// (as opposed to a local endpoint like ollama/lmstudio, which need none).
func providerNeedsKey(provider string) bool {
	switch provider {
	case "claude", "together", "openrouter", "openai", "gemini", "orcarouter", "musespark", "meta":
		return true
	default:
		return false
	}
}

// defaultObjective is the --objective default; mode only rewrites the
// objective when the user left it at this default (a custom objective wins).
const defaultObjective = "find all vulnerabilities"

// applyMode turns the campaign mode into concrete behavior. Modes are LLM-
// steered via the objective (the swarm pursues what the objective says), plus
// one hard toggle: ASM is surface-mapping only, so it turns active exploitation
// off. A user-set --objective or explicit --active-scan is always respected.
func applyMode(mode, objective string, activeScan, activeScanSet bool) (string, bool) {
	obj := objective
	if objective == defaultObjective { // only fill in the default
		switch mode {
		case "bugbounty":
			obj = "find and prove real, reportable vulnerabilities suitable for a bug-bounty submission — prioritize by severity, prove exploitability with evidence, and avoid duplicates"
		case "ctf":
			obj = "capture the flag: gain an initial foothold, escalate privileges, and locate flag values (e.g. flag{...} / user & root flags)"
		case "asm":
			obj = "map and inventory the attack surface — hosts, endpoints, technologies, and exposures — without exploiting anything"
		}
	}
	// ASM is reconnaissance-only: no active attack tools unless the operator
	// explicitly asked for them.
	if mode == "asm" && !activeScanSet {
		activeScan = false
	}
	return obj, activeScan
}

// modeSummary is a one-line human description of what a mode does, for the CLI
// banner and the launcher.
func modeSummary(mode string) string {
	switch mode {
	case "bugbounty":
		return "reportable, deduped, severity-ranked findings"
	case "ctf":
		return "foothold → privesc → capture flags"
	case "asm":
		return "attack-surface mapping only (no exploitation)"
	default:
		return "find and prove all vulnerabilities"
	}
}

func promptForAPIKeyOnce(provider string) string {
	label := providerKeyLabel(provider)
	fmt.Println()
	fmt.Println(colorYellow("  No "+label+" found.") + " Paste one to continue, or Ctrl-C to cancel.")
	fmt.Println(colorDim("  Tip: next time, run ") + colorCyan("pentestswarm init") + colorDim(" to set this up once and forget it."))
	fmt.Print("  " + colorCyan("api key> "))
	scanner := bufio.NewScanner(os.Stdin)
	key := ""
	if scanner.Scan() {
		key = strings.TrimSpace(scanner.Text())
	}
	if key == "" {
		return ""
	}
	// Only Claude has a dedicated OS-keychain slot today; for other
	// providers use the key for this run (config.yaml / env persist it).
	if provider == "claude" {
		fmt.Print("  Save to OS keychain so we don't ask again? [Y/n] ")
		answer := ""
		if scanner.Scan() {
			answer = strings.ToLower(strings.TrimSpace(scanner.Text()))
		}
		if answer == "" || answer == "y" || answer == "yes" {
			if err := keychain.Set(keychain.KeyClaudeAPI, key); err != nil {
				fmt.Printf("  %s couldn't save to keychain (%s) — using this run only.\n", colorYellow("[warn]"), err)
			} else {
				fmt.Printf("  %s stored in keychain\n", colorGreen("[ok]"))
			}
		}
	}
	return key
}

// providerKeyLabel names the key a provider expects, for prompts.
func providerKeyLabel(provider string) string {
	switch provider {
	case "claude":
		return "Anthropic Claude API key"
	case "together":
		return "Together AI API key"
	case "gemini":
		return "Google Gemini API key"
	case "orcarouter":
		return "OrcaRouter API key"
	case "openrouter":
		return "OpenRouter API key"
	default:
		return "API key"
	}
}

func init() {
	scanCmd.Flags().String("scope", "", "CIDR or domain scope, comma-separated (required)")
	scanCmd.Flags().String("targets", "", "scan MULTIPLE targets as a sequential batch — a comma-separated list or a file with one target per line (per-target reports + a roll-up)")
	scanCmd.Flags().String("exclude", "", "guardrail: CIDRs/IPs to EXCLUDE from scope even if inside an allowed range (comma-separated)")
	scanCmd.Flags().String("allow-ports", "", "guardrail: restrict testing to these ports (comma-separated, e.g. 80,443); empty = all ports")
	scanCmd.Flags().Float64("max-rps", 0, "guardrail: cap the active-probe request rate (requests/sec); 0 = default (5)")
	scanCmd.Flags().Bool("lab", false, "spin up a bundled, legal vulnerable target and scan it — no target/scope needed")
	scanCmd.Flags().String("lab-target", "juiceshop", "which bundled lab to run with --lab: juiceshop (single Node app) | crapi (multi-container API mesh)")
	scanCmd.Flags().String("objective", "find all vulnerabilities", "what to find")
	scanCmd.Flags().String("mode", "manual", "manual|bugbounty|asm|ctf")
	scanCmd.Flags().String("provider", "", "claude|together|openrouter|openai|gemini|ollama|lmstudio|orcarouter|musespark|bedrock (overrides config; 'together'/'openrouter' = per-role model mixture; 'bedrock' = one Converse model, set with --model)")
	scanCmd.Flags().String("model", "", "model id (overrides config; for bedrock, a required Bedrock model ID or inference profile, e.g. zai.glm-5)")
	scanCmd.Flags().String("aws-profile", "", "AWS shared-config profile for --provider bedrock (overrides orchestrator.aws_profile)")
	scanCmd.Flags().String("aws-region", "", "AWS region for --provider bedrock (overrides orchestrator.region; default us-east-1)")
	scanCmd.Flags().String("nuclei-severity", "critical,high,medium", "comma-separated nuclei severity filter; add low,info to surface config findings (missing headers, exposed docs) at the cost of a longer scan")
	scanCmd.Flags().Bool("active-scan", true, "for web targets, run the active attack tools (dalfox/sqlmap/nikto/ffuf) that probe for exploitable XSS/SQLi; set false for passive-only recon")
	scanCmd.Flags().Bool("browser", false, "headless-browser recon: render JS frontends in a real browser and harvest the back-end API calls they make (reaches SPAs / past JS challenges; needs Chrome/Brave/Chromium)")
	scanCmd.Flags().Bool("verify-poc", false, "self-verify findings: run each generated proof-of-concept against the target and mark it VERIFIED only if it fires (executes generated code; needs python3; ignored under --dry-run/--safe-mode)")
	scanCmd.Flags().Bool("verify", false, "external verification oracles: confirm high-stakes findings against the live target with a non-LLM signal — out-of-band callback (needs interactsh-client), differential response, or timing — and trust that verdict over the model (ignored under --dry-run/--safe-mode)")
	scanCmd.Flags().StringArray("header", nil, "authenticated-session header to send on every request, 'Name: Value' (repeatable) — reaches auth-gated bugs (IDOR/BFLA/ATO)")
	scanCmd.Flags().String("cookie", "", "Cookie header value for an authenticated session (e.g. 'session=abc; other=xyz')")
	scanCmd.Flags().String("auth", "", "bearer token for the Authorization header (a leading 'Bearer ' is added if absent)")
	scanCmd.Flags().Bool("dry-run", false, "show planned commands without executing")
	scanCmd.Flags().String("output", "./reports", "output directory for report")
	scanCmd.Flags().String("format", "md", "report format: md|html|json|sarif|shareable|snapshot|all (snapshot = the armur-contracts AssessmentSnapshot the rest of the suite consumes; PDF via 'pentestswarm report --format pdf')")
	scanCmd.Flags().Bool("follow", false, "stream live output (default when interactive)")
	scanCmd.Flags().Bool("strict", false, "abort on any LLM error instead of degrading to heuristics")
	scanCmd.Flags().Bool("swarm", false, "use the stigmergic swarm scheduler (experimental); default is the sequential 5-phase runner")
	scanCmd.Flags().Bool("dashboard", true, "with --swarm, serve a live web dashboard on localhost (agents, findings, graded report); --dashboard=false to disable")
	scanCmd.Flags().Bool("tui", false, "watch the campaign in a full-screen terminal dashboard (live agents, phases, findings, event log) instead of scrolling output")
	scanCmd.Flags().String("exploration-bias", "med", "swarm pheromone scaling: low|med|high (breadth-first = high, depth-first = low)")
	scanCmd.Flags().Bool("publish-unverified", false, "include suspected-but-not-reproduced findings in the report (aggressive mode)")
	scanCmd.Flags().Bool("estimate", false, "print expected LLM spend in USD and exit without scanning")
	scanCmd.Flags().Float64("budget", 0, "hard per-run spend cap in USD; the run winds down gracefully once cumulative LLM cost reaches it (0 = no cap)")
	scanCmd.Flags().Bool("demo", false, "offline demo: replay a real campaign (no network, no LLM, no key) into the TUI + dashboard — for talks where the wifi can't be trusted")
	scanCmd.Flags().String("demo-target", "crapi", "which bundled target to replay with --demo: crapi | vampi | dvga | nodegoat")
	scanCmd.Flags().String("context", "", "path to a folder of your own material (prior reports, tool output, codebase); parsed and seeded into the swarm to skip rediscovery")
	scanCmd.Flags().String("discovery", "", "path to a Hayagriva DiscoveryBundle JSON; its endpoints warm-start the swarm (recon still runs as fallback)")
	scanCmd.Flags().Bool("authorized", false, "affirm you are authorized to test the target (for non-interactive/CI use; records the Responsible Use acceptance)")
	scanCmd.Flags().Bool("jev", false, "route final false-positive filtering through TypeSafe's Jev model (needs a TypeSafe key via TYPESAFE_API_KEY or --jev-key)")
	scanCmd.Flags().Bool("jev-adaptive", false, "adaptive attack-path scoring: Jev scores the swarm's candidate attack strategies in real time and pursues the best first (needs a TypeSafe key)")
	scanCmd.Flags().String("jev-key", "", "TypeSafe API key for the Jev false-positive filter (or set TYPESAFE_API_KEY)")
	scanCmd.Flags().String("target-class", "medium", "estimate sizing: small | medium | large")
	scanCmd.Flags().Bool("safe-mode", false, "block destructive tokens (rm/DROP/kill/chmod/...) before execution; required by programs that disallow automated scanning")
	scanCmd.Flags().Bool("assist", false, "ask y/N before every executed step (human-in-the-loop)")

	// Note: --scope is no longer marked required. When omitted, we default
	// to the target itself (4.8.5: simplicity). Researchers wanting a wider
	// scope (CIDR / wildcards / multiple domains) still pass --scope.

	rootCmd.AddCommand(scanCmd)
}
