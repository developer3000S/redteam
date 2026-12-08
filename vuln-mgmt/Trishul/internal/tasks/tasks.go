package tasks

import (
	"context"
	"errors"
	"fmt"
	"github.com/Armur-Ai/Trishul/internal/agentsec"
	"github.com/Armur-Ai/Trishul/internal/config"
	"github.com/Armur-Ai/Trishul/internal/exploitability"
	"github.com/Armur-Ai/Trishul/internal/logger"
	tools "github.com/Armur-Ai/Trishul/internal/tools"
	utils "github.com/Armur-Ai/Trishul/pkg"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ScanError captures a tool-level failure that occurred during a scan.
type ScanError struct {
	Tool    string `json:"tool"`
	Message string `json:"message"`
}

// toolResult holds the output of a single tool execution.
type toolResult struct {
	name   string
	result map[string]interface{}
	err    error
}

// maxConcurrency returns the configured tool concurrency limit.
func maxConcurrency() int {
	if v := os.Getenv("MAX_TOOL_CONCURRENCY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 5
}

// toolTimeout returns the per-tool execution timeout.
func toolTimeout() time.Duration {
	if v := os.Getenv("TOOL_TIMEOUT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 300 * time.Second
}

// qualityProfileEnabled reports whether code-quality tools should run. They are
// off in the default 'security' profile and on under 'quality' or 'all'.
func qualityProfileEnabled() bool {
	switch strings.ToLower(os.Getenv("TRISHUL_PROFILE")) {
	case "quality", "all":
		return true
	}
	return false
}

// web3Enabled reports whether the opt-in smart-contract (web3) profile is on.
// Slither/Mythril are out of scope for the default code scanner and run only
// when explicitly requested via TRISHUL_PROFILE=web3|all or TRISHUL_WEB3=1.
func web3Enabled() bool {
	switch strings.ToLower(os.Getenv("TRISHUL_PROFILE")) {
	case "web3", "all":
		return true
	}
	switch strings.ToLower(os.Getenv("TRISHUL_WEB3")) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// withTimeout wraps a tool runner so that it is cancelled after the configured
// per-tool timeout. If the context expires the runner returns a ScanError.
func withTimeout(name string, run func() toolResult) func() toolResult {
	return func() toolResult {
		// Profile gating: code-quality tools are omitted from the default
		// 'security' profile. This is an intentional omission, not an error.
		if tools.IsQualityTool(name) && !qualityProfileEnabled() {
			return toolResult{name: name, result: map[string]interface{}{}}
		}
		// Honest status: if a tool's required binary is known-missing, record it
		// as skipped rather than running it to an empty (false "clean") result.
		if tools.IsToolSkippable(name) {
			bin, _ := tools.RequiredBinary(name)
			logger.Info().Str("tool", name).Str("binary", bin).Msg("skipped: required tool not installed")
			return toolResult{name: name, err: fmt.Errorf("%s: %w (binary %q not found on PATH)", name, tools.ErrToolUnavailable, bin)}
		}
		ctx, cancel := context.WithTimeout(context.Background(), toolTimeout())
		defer cancel()

		ch := make(chan toolResult, 1)
		go func() { ch <- run() }()

		select {
		case res := <-ch:
			return res
		case <-ctx.Done():
			logger.Warn().Str("tool", name).Dur("timeout", toolTimeout()).Msg("tool timed out")
			return toolResult{name: name, err: fmt.Errorf("tool %s timed out after %v", name, toolTimeout())}
		}
	}
}

// countFindings totals the findings across every category of a tool result.
func countFindings(result map[string]interface{}) int {
	n := 0
	for _, v := range result {
		if list, ok := v.([]interface{}); ok {
			n += len(list)
		}
	}
	return n
}

// drainResults consumes tool results into categorized, classifying and logging
// each tool's structured ToolOutcome, and returns the per-tool scan errors so a
// skipped/failed tool is recorded rather than silently dropped.
func drainResults(ch <-chan toolResult, categorized map[string][]interface{}) []ScanError {
	var scanErrors []ScanError
	for res := range ch {
		if res.err != nil {
			logger.Info().Str("tool", res.name).Str("outcome", string(tools.ClassifyOutcome(res.err, 0))).Msg("tool finished")
			scanErrors = append(scanErrors, ScanError{Tool: res.name, Message: res.err.Error()})
			continue
		}
		n := countFindings(res.result)
		logger.Debug().Str("tool", res.name).Str("outcome", string(tools.ClassifyOutcome(nil, n))).Int("findings", n).Msg("tool finished")
		mergeResultss(categorized, res.result)
	}
	return scanErrors
}

// runParallel executes a set of named tool functions concurrently up to the
// configured concurrency limit and returns aggregated results + per-tool errors.
func runParallel(dirPath string, runners []func() toolResult) (map[string][]interface{}, []ScanError) {
	sem := make(chan struct{}, maxConcurrency())
	ch := make(chan toolResult, len(runners))
	var wg sync.WaitGroup

	for _, run := range runners {
		wg.Add(1)
		run := run
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ch <- run()
		}()
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	categorized := utils.InitCategorizedResults()
	scanErrors := drainResults(ch, categorized)
	return categorized, scanErrors
}

// runParallelAdvanced is identical to runParallel but seeds with advanced categories.
func runParallelAdvanced(dirPath string, runners []func() toolResult) (map[string][]interface{}, []ScanError) {
	sem := make(chan struct{}, maxConcurrency())
	ch := make(chan toolResult, len(runners))
	var wg sync.WaitGroup

	for _, run := range runners {
		wg.Add(1)
		run := run
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ch <- run()
		}()
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	categorized := utils.InitAdvancedCategorizedResults()
	scanErrors := drainResults(ch, categorized)
	return categorized, scanErrors
}

func RunScanTask(repositoryURL, language string) map[string]interface{} {
	defer func() {
		if r := recover(); r != nil {
			logger.Error().Str("repo", repositoryURL).Msgf("panic recovered during scan: %v", r)
		}
	}()

	dirPath, err := utils.CloneRepo(repositoryURL)
	if err != nil {
		logger.Error().Str("repo", repositoryURL).Err(err).Msg("failed to clone repository")
		return map[string]interface{}{
			"status": "failed",
			"error":  err.Error(),
		}
	}

	if language == "" {
		language = utils.DetectRepoLanguage(dirPath)
		logger.Info().Str("repo", repositoryURL).Str("language", language).Msg("language detected")
	} else {
		if err := utils.RemoveNonRelevantFiles(dirPath, language); err != nil {
			logger.Error().Str("repo", repositoryURL).Err(err).Msg("failed to remove non-relevant files")
			return map[string]interface{}{
				"status": "failed",
				"error":  err.Error(),
			}
		}
	}

	categorizedResults, scanErrors, err := RunSimpleScan(dirPath, language)
	if err != nil {
		return map[string]interface{}{
			"status": "failed",
			"error":  err.Error(),
		}
	}
	if len(scanErrors) > 0 {
		categorizedResults["scan_errors"] = scanErrors
	}
	return categorizedResults
}

func RunScanTaskLocal(repoPath, language string) map[string]interface{} {
	defer func() {
		if r := recover(); r != nil {
			logger.Error().Str("path", repoPath).Msgf("panic recovered during scan: %v", r)
		}
	}()

	if language == "" {
		language = utils.DetectRepoLanguage(repoPath)
		logger.Info().Str("path", repoPath).Str("language", language).Msg("language detected")
	} else {
		if err := utils.RemoveNonRelevantFiles(repoPath, language); err != nil {
			logger.Error().Str("path", repoPath).Err(err).Msg("failed to remove non-relevant files")
			return map[string]interface{}{
				"status": "failed",
				"error":  err.Error(),
			}
		}
	}

	categorizedResults, scanErrors, err := RunSimpleScanLocal(repoPath, language)
	if err != nil {
		return map[string]interface{}{
			"status": "failed",
			"error":  err.Error(),
		}
	}
	if len(scanErrors) > 0 {
		categorizedResults["scan_errors"] = scanErrors
	}
	return categorizedResults
}

func AdvancedScanRepositoryTask(repositoryURL, language string) map[string]interface{} {
	defer func() {
		if r := recover(); r != nil {
			logger.Error().Str("repo", repositoryURL).Msgf("panic recovered during advanced scan: %v", r)
		}
	}()

	dirPath, err := utils.CloneRepo(repositoryURL)
	if err != nil {
		logger.Error().Str("repo", repositoryURL).Err(err).Msg("failed to clone repository")
		return map[string]interface{}{
			"status": "failed",
			"error":  err.Error(),
		}
	}

	if language == "" {
		language = utils.DetectRepoLanguage(dirPath)
		logger.Info().Str("repo", repositoryURL).Str("language", language).Msg("language detected")
	} else {
		if err := utils.RemoveNonRelevantFiles(dirPath, language); err != nil {
			logger.Error().Str("repo", repositoryURL).Err(err).Msg("failed to remove non-relevant files")
			return map[string]interface{}{
				"status": "failed",
				"error":  err.Error(),
			}
		}
	}

	categorizedResults, scanErrors, err := RunAdvancedScans(dirPath, language)
	if err != nil {
		logger.Error().Str("repo", repositoryURL).Err(err).Msg("advanced scan failed")
		return map[string]interface{}{
			"status": "failed",
			"error":  err.Error(),
		}
	}
	if len(scanErrors) > 0 {
		categorizedResults["scan_errors"] = scanErrors
	}
	return categorizedResults
}

// applyProjectConfig filters a set of named runners according to the project
// config's tool allow/block lists, then appends any configured plugins.
func applyProjectConfig(
	dirPath string,
	language string,
	runners []func() toolResult,
	namedRunners []string, // parallel slice of tool names (same order as runners)
	cfg *config.ArmurConfig,
) []func() toolResult {
	if cfg == nil {
		return runners
	}

	// Filter by IsToolEnabled.
	var filtered []func() toolResult
	for i, run := range runners {
		name := ""
		if i < len(namedRunners) {
			name = namedRunners[i]
		}
		if name == "" || cfg.IsToolEnabled(name) {
			filtered = append(filtered, run)
		}
	}

	// Append plugin runners for applicable plugins.
	for _, plugin := range cfg.Plugins {
		plugin := plugin // capture loop var
		if plugin.Language != "" && plugin.Language != language {
			continue
		}
		filtered = append(filtered, withTimeout(plugin.Name, func() toolResult {
			result, err := plugin.RunPlugin(dirPath)
			return toolResult{name: plugin.Name, result: result, err: err}
		}))
	}

	return filtered
}

// RunSimpleScan runs the standard tool suite concurrently and returns results.
func RunSimpleScan(dirPath string, language string) (map[string]interface{}, []ScanError, error) {
	runners, names := buildSimpleScanRunnersNamed(dirPath, language)
	if cfg, err := config.LoadProjectConfig(dirPath); err == nil {
		runners = applyProjectConfig(dirPath, language, runners, names, cfg)
	}
	categorized, scanErrors := runParallel(dirPath, runners)

	if err := utils.SafeRemoveAll(dirPath); err != nil {
		return nil, scanErrors, fmt.Errorf("failed to remove directory: %v", err)
	}
	newCatResult := utils.ConvertCategorizedResults(categorized)
	out := utils.ReformatScanResults(newCatResult)
	// Surface the built-in, dependency-free analyzers (infra / secrets / agent
	// security) that the standard formatter omits, matching RunSimpleScanLocal.
	adv := utils.ReformatAdvancedScanResults(newCatResult)
	out[utils.INFRA_SECURITY] = sortFlatFindings(adv[utils.INFRA_SECURITY])
	out[utils.SECRET_DETECTION] = sortFlatFindings(adv[utils.SECRET_DETECTION])
	out[utils.AGENT_SECURITY] = sortFlatFindings(newCatResult[utils.AGENT_SECURITY])
	out[utils.EXPLOITABILITY] = correlatedExploitability(out, newCatResult)
	out[utils.VIBE_SECURITY] = sortFlatFindings(newCatResult[utils.VIBE_SECURITY])
	return out, scanErrors, nil
}

// correlatedExploitability returns the exploitability findings augmented with
// LIVE-EXPLOITABLE correlations: for each exploitability finding whose CVE is
// also confirmed present by SCA, a joined critical finding is appended. out must
// already hold the SCA category.
func correlatedExploitability(out, newCatResult map[string]interface{}) []interface{} {
	expFlat := sortFlatFindings(newCatResult[utils.EXPLOITABILITY])
	scaCVEs := exploitability.CVEsFromSCA([]interface{}{out[utils.SCA], newCatResult[utils.SCA]})
	if corr := exploitability.CorrelateMaps(expFlat, scaCVEs); len(corr) > 0 {
		expFlat = append(expFlat, corr...)
	}
	return sortFlatFindings(expFlat)
}

// sortFlatFindings returns the flat finding maps in a stable order (path, line,
// check_id). The vibe_security category aggregates findings from several
// analyzers that run concurrently, so their merged order is otherwise
// non-deterministic — which would churn SARIF/CLI diffs run to run. Always
// returns a non-nil slice.
func sortFlatFindings(v interface{}) []interface{} {
	var items []interface{}
	switch s := v.(type) {
	case []interface{}:
		items = s
	case []map[string]interface{}:
		// The advanced formatter returns some categories as []map; normalize.
		items = make([]interface{}, len(s))
		for i := range s {
			items[i] = s[i]
		}
	default:
		return []interface{}{}
	}
	// key unwraps a grouped entry ({issues:[...], message}) to its first issue so
	// grouped categories (infra_security) sort as stably as flat ones.
	key := func(m interface{}) (string, int, string) {
		mm, ok := m.(map[string]interface{})
		if !ok {
			return "", 0, ""
		}
		if iss, ok := mm["issues"].([]interface{}); ok && len(iss) > 0 {
			if f, ok := iss[0].(map[string]interface{}); ok {
				mm = f
			}
		}
		s := func(k string) string {
			if v, ok := mm[k].(string); ok {
				return v
			}
			return ""
		}
		var ln int
		switch l := mm["line"].(type) {
		case int:
			ln = l
		case float64:
			ln = int(l)
		}
		return s("path"), ln, s("check_id")
	}
	sort.SliceStable(items, func(i, j int) bool {
		pi, li, ci := key(items[i])
		pj, lj, cj := key(items[j])
		if pi != pj {
			return pi < pj
		}
		if li != lj {
			return li < lj
		}
		return ci < cj
	})
	return items
}

// RunSimpleScanLocal is RunSimpleScan without directory cleanup (for local paths).
func RunSimpleScanLocal(dirPath string, language string) (map[string]interface{}, []ScanError, error) {
	runners, names := buildSimpleScanRunnersNamed(dirPath, language)
	if cfg, err := config.LoadProjectConfig(dirPath); err == nil {
		runners = applyProjectConfig(dirPath, language, runners, names, cfg)
	}
	categorized, scanErrors := runParallel(dirPath, runners)

	newCatResult := utils.ConvertCategorizedResults(categorized)
	out := utils.ReformatScanResults(newCatResult)
	// Surface the built-in, dependency-free analyzers (Supabase RLS -> infra,
	// client secrets -> secrets) whose categories the standard formatter omits.
	adv := utils.ReformatAdvancedScanResults(newCatResult)
	out[utils.INFRA_SECURITY] = sortFlatFindings(adv[utils.INFRA_SECURITY])
	out[utils.SECRET_DETECTION] = sortFlatFindings(adv[utils.SECRET_DETECTION])
	// Agent-security findings are already flat maps; surface them directly.
	out[utils.AGENT_SECURITY] = sortFlatFindings(newCatResult[utils.AGENT_SECURITY])
	out[utils.EXPLOITABILITY] = correlatedExploitability(out, newCatResult)
	out[utils.VIBE_SECURITY] = sortFlatFindings(newCatResult[utils.VIBE_SECURITY])
	return out, scanErrors, nil
}

// buildSimpleScanRunners returns the set of tool runners for a standard scan.
// Each runner is wrapped with a per-tool timeout.
func buildSimpleScanRunners(dirPath, language string) []func() toolResult {
	runners, _ := buildSimpleScanRunnersNamed(dirPath, language)
	return runners
}

// buildSimpleScanRunnersNamed is like buildSimpleScanRunners but also returns the
// tool name for each runner (parallel slices) so callers can apply config filtering.
func buildSimpleScanRunnersNamed(dirPath, language string) ([]func() toolResult, []string) {
	runners := []func() toolResult{
		withTimeout("semgrep", func() toolResult {
			r, err := tools.RunSemgrep(dirPath, "--config=auto")
			return toolResult{"semgrep", r, err}
		}),
		// Built-in, dependency-free analyzers run on every scan (read-only).
		withTimeout("supabase-rls", func() toolResult {
			r, err := tools.RunSupabaseRLS(dirPath)
			return toolResult{"supabase-rls", r, err}
		}),
		withTimeout("client-secrets", func() toolResult {
			r, err := tools.RunClientSecretExposure(dirPath)
			return toolResult{"client-secrets", r, err}
		}),
		withTimeout("exploitability", func() toolResult {
			findings, _ := exploitability.AnalyzePath(dirPath)
			return toolResult{"exploitability", map[string]interface{}{
				utils.EXPLOITABILITY: exploitability.ToFindingMaps(findings),
			}, nil}
		}),
		withTimeout("agent-security", func() toolResult {
			findings, _ := agentsec.AnalyzePath(dirPath)
			return toolResult{"agent-security", map[string]interface{}{
				utils.AGENT_SECURITY: agentsec.ToFindingMaps(findings),
			}, nil}
		}),
		withTimeout("placeholder-security", func() toolResult {
			r, err := tools.RunPlaceholderSecurity(dirPath)
			return toolResult{"placeholder-security", r, err}
		}),
		withTimeout("abuse-controls", func() toolResult {
			r, err := tools.RunAbuseControls(dirPath)
			return toolResult{"abuse-controls", r, err}
		}),
		withTimeout("webhook-verification", func() toolResult {
			r, err := tools.RunWebhookVerification(dirPath)
			return toolResult{"webhook-verification", r, err}
		}),
		withTimeout("llm-integration", func() toolResult {
			r, err := tools.RunUnsafeLLMIntegration(dirPath)
			return toolResult{"llm-integration", r, err}
		}),
		withTimeout("route-authorization", func() toolResult {
			r, err := tools.RunRouteAuth(dirPath)
			return toolResult{"route-authorization", r, err}
		}),
		withTimeout("dependency-provenance", func() toolResult {
			r, err := tools.RunDependencyProvenance(dirPath)
			return toolResult{"dependency-provenance", r, err}
		}),
		withTimeout("firebase-rules", func() toolResult {
			r, err := tools.RunFirebaseRules(dirPath)
			return toolResult{"firebase-rules", r, err}
		}),
		withTimeout("detect-secrets", func() toolResult {
			r, err := tools.RunDetectSecrets(dirPath)
			return toolResult{"detect-secrets", r, err}
		}),
		withTimeout("shellcheck", func() toolResult {
			r, err := tools.RunShellcheck(dirPath)
			return toolResult{"shellcheck", r, err}
		}),
		withTimeout("bearer", func() toolResult {
			r, err := tools.RunBearer(dirPath)
			return toolResult{"bearer", r, err}
		}),
		withTimeout("gixy", func() toolResult {
			r, err := tools.RunGixy(dirPath)
			return toolResult{"gixy", r, err}
		}),
		withTimeout("tflint", func() toolResult {
			r, err := tools.RunTflint(dirPath)
			return toolResult{"tflint", r, err}
		}),
		withTimeout("ansible-lint", func() toolResult {
			r, err := tools.RunAnsibleLint(dirPath)
			return toolResult{"ansible-lint", r, err}
		}),
		withTimeout("secretlint", func() toolResult {
			r, err := tools.RunSecretlint(dirPath)
			return toolResult{"secretlint", r, err}
		}),
	}
	names := []string{"semgrep", "supabase-rls", "client-secrets", "exploitability", "agent-security", "placeholder-security", "abuse-controls", "webhook-verification", "llm-integration", "route-authorization", "dependency-provenance", "firebase-rules", "detect-secrets", "shellcheck", "bearer", "gixy", "tflint", "ansible-lint", "secretlint"}

	switch language {
	case "go":
		runners = append(runners,
			withTimeout("gosec", func() toolResult {
				r, err := tools.RunGosec(dirPath)
				return toolResult{"gosec", r, err}
			}),
			withTimeout("golint", func() toolResult {
				r, err := tools.RunGolint(dirPath)
				return toolResult{"golint", r, err}
			}),
			withTimeout("govet", func() toolResult {
				r, err := tools.RunGovet(dirPath)
				return toolResult{"govet", r, err}
			}),
			withTimeout("staticcheck", func() toolResult {
				r, err := tools.RunStaticCheck(dirPath)
				return toolResult{"staticcheck", r, err}
			}),
			withTimeout("gocyclo", func() toolResult {
				r, err := tools.RunGocyclo(dirPath)
				return toolResult{"gocyclo", r, err}
			}),
		)
		names = append(names, "gosec", "golint", "govet", "staticcheck", "gocyclo")
	case "py":
		runners = append(runners,
			withTimeout("bandit", func() toolResult {
				r, err := tools.RunBandit(dirPath)
				return toolResult{"bandit", r, err}
			}),
			withTimeout("pydocstyle", func() toolResult {
				r, err := tools.RunPydocstyle(dirPath)
				return toolResult{"pydocstyle", r, err}
			}),
			withTimeout("radon", func() toolResult {
				r, err := tools.RunRadon(dirPath)
				return toolResult{"radon", r, err}
			}),
			withTimeout("pylint", func() toolResult {
				r, err := tools.RunPylint(dirPath)
				return toolResult{"pylint", r, err}
			}),
			withTimeout("pip-audit", func() toolResult {
				r, err := tools.RunPipAudit(dirPath)
				return toolResult{"pip-audit", r, err}
			}),
		)
		names = append(names, "bandit", "pydocstyle", "radon", "pylint", "pip-audit")
	case "js":
		runners = append(runners,
			withTimeout("eslint", func() toolResult {
				r, err := tools.RunESLintOnRepo(dirPath)
				return toolResult{"eslint", r, err}
			}),
			withTimeout("njsscan", func() toolResult {
				r, err := tools.RunNjsscan(dirPath)
				return toolResult{"njsscan", r, err}
			}),
			withTimeout("retire", func() toolResult {
				r, err := tools.RunRetire(dirPath)
				return toolResult{"retire", r, err}
			}),
		)
		names = append(names, "eslint", "njsscan", "retire")
	case "rust":
		runners = append(runners,
			withTimeout("cargo-audit", func() toolResult {
				r, err := tools.RunCargoAudit(dirPath)
				return toolResult{"cargo-audit", r, err}
			}),
			withTimeout("cargo-geiger", func() toolResult {
				r, err := tools.RunCargoGeiger(dirPath)
				return toolResult{"cargo-geiger", r, err}
			}),
			withTimeout("clippy", func() toolResult {
				r, err := tools.RunClippy(dirPath)
				return toolResult{"clippy", r, err}
			}),
		)
		names = append(names, "cargo-audit", "cargo-geiger", "clippy")
	case "java":
		runners = append(runners,
			withTimeout("spotbugs", func() toolResult {
				r, err := tools.RunSpotBugs(dirPath)
				return toolResult{"spotbugs", r, err}
			}),
			withTimeout("pmd", func() toolResult {
				r, err := tools.RunPMD(dirPath)
				return toolResult{"pmd", r, err}
			}),
			withTimeout("dependency-check", func() toolResult {
				r, err := tools.RunDependencyCheck(dirPath)
				return toolResult{"dependency-check", r, err}
			}),
		)
		names = append(names, "spotbugs", "pmd", "dependency-check")
	case "ruby":
		runners = append(runners,
			withTimeout("brakeman", func() toolResult {
				r, err := tools.RunBrakeman(dirPath)
				return toolResult{"brakeman", r, err}
			}),
			withTimeout("bundler-audit", func() toolResult {
				r, err := tools.RunBundlerAudit(dirPath)
				return toolResult{"bundler-audit", r, err}
			}),
		)
		names = append(names, "brakeman", "bundler-audit")
	case "php":
		runners = append(runners,
			withTimeout("phpcs", func() toolResult {
				r, err := tools.RunPHPCS(dirPath)
				return toolResult{"phpcs", r, err}
			}),
			withTimeout("psalm", func() toolResult {
				r, err := tools.RunPsalm(dirPath)
				return toolResult{"psalm", r, err}
			}),
		)
		names = append(names, "phpcs", "psalm")
	case "c":
		runners = append(runners,
			withTimeout("cppcheck", func() toolResult {
				r, err := tools.RunCppcheck(dirPath)
				return toolResult{"cppcheck", r, err}
			}),
			withTimeout("flawfinder", func() toolResult {
				r, err := tools.RunFlawfinder(dirPath)
				return toolResult{"flawfinder", r, err}
			}),
		)
		names = append(names, "cppcheck", "flawfinder")
	case "iac":
		runners = append(runners,
			withTimeout("hadolint", func() toolResult {
				r, err := tools.RunHadolint(dirPath)
				return toolResult{"hadolint", r, err}
			}),
			withTimeout("tfsec", func() toolResult {
				r, err := tools.RunTfsec(dirPath)
				return toolResult{"tfsec", r, err}
			}),
			withTimeout("kics", func() toolResult {
				r, err := tools.RunKICS(dirPath)
				return toolResult{"kics", r, err}
			}),
			withTimeout("kube-linter", func() toolResult {
				r, err := tools.RunKubeLinter(dirPath)
				return toolResult{"kube-linter", r, err}
			}),
			withTimeout("kube-score", func() toolResult {
				r, err := tools.RunKubeScore(dirPath)
				return toolResult{"kube-score", r, err}
			}),
		)
		names = append(names, "hadolint", "tfsec", "kics", "kube-linter", "kube-score")
	case "sol":
		// Smart-contract analysis (Slither/Mythril) is out of scope for the
		// default code scanner; run it only under the opt-in web3 profile.
		if web3Enabled() {
			runners = append(runners,
				withTimeout("slither", func() toolResult {
					r, err := tools.RunSlither(dirPath)
					return toolResult{"slither", r, err}
				}),
				withTimeout("mythril", func() toolResult {
					r, err := tools.RunMythril(dirPath)
					return toolResult{"mythril", r, err}
				}),
			)
			names = append(names, "slither", "mythril")
		} else {
			logger.Info().Msg("smart-contract tools (slither/mythril) are off by default; set TRISHUL_PROFILE=web3 to enable")
		}
	case "elixir":
		runners = append(runners,
			withTimeout("sobelow", func() toolResult {
				r, err := tools.RunSobelow(dirPath)
				return toolResult{"sobelow", r, err}
			}),
		)
		names = append(names, "sobelow")
	}

	return runners, names
}

// RunAdvancedScans runs the full advanced tool suite concurrently.
func RunAdvancedScans(dirPath string, language string) (map[string]interface{}, []ScanError, error) {
	runners := []func() toolResult{
		withTimeout("jscpd", func() toolResult {
			r, err := tools.RunJSCPD(dirPath)
			return toolResult{"jscpd", r, err}
		}),
		withTimeout("checkov", func() toolResult {
			r, err := tools.RunCheckov(dirPath)
			return toolResult{"checkov", r, err}
		}),
		withTimeout("trufflehog", func() toolResult {
			r, err := tools.RunTrufflehog(dirPath)
			return toolResult{"trufflehog", r, err}
		}),
		withTimeout("trivy", func() toolResult {
			r, err := tools.RunTrivy(dirPath)
			return toolResult{"trivy", r, err}
		}),
		withTimeout("osv-scanner", func() toolResult {
			r, err := tools.RunOSVScanner(dirPath)
			return toolResult{"osv-scanner", r, err}
		}),
	}

	switch language {
	case "go":
		runners = append(runners, withTimeout("deadcode", func() toolResult {
			r, err := tools.RunGoDeadcode(dirPath)
			return toolResult{"deadcode", r, err}
		}))
	case "py":
		runners = append(runners, withTimeout("vulture", func() toolResult {
			r, err := tools.RunVulture(dirPath)
			return toolResult{"vulture", r, err}
		}))
	case "js":
		runners = append(runners, withTimeout("eslint-advanced", func() toolResult {
			r, err := tools.RunESLintAdvanced(dirPath)
			return toolResult{"eslint-advanced", r, err}
		}))
	}

	categorized, scanErrors := runParallelAdvanced(dirPath, runners)

	if err := utils.SafeRemoveAll(dirPath); err != nil {
		return nil, scanErrors, fmt.Errorf("failed to remove directory: %v", err)
	}
	newCatResult := utils.ConvertCategorizedResults(categorized)
	return utils.ReformatAdvancedScanResults(newCatResult), scanErrors, nil
}

func mergeResultss(categorizedResults map[string][]interface{}, newResults map[string]interface{}) {
	for key, newValue := range newResults {
		if newValue == nil {
			if _, exists := categorizedResults[key]; !exists {
				categorizedResults[key] = []interface{}{}
			}
			continue
		}

		newSlice, ok := newValue.([]interface{})
		if !ok {
			continue
		}

		if len(newSlice) == 0 {
			if _, exists := categorizedResults[key]; !exists {
				categorizedResults[key] = []interface{}{}
			}
			continue
		}

		if existingSlice, exists := categorizedResults[key]; exists {
			categorizedResults[key] = append(existingSlice, newSlice...)
		} else {
			categorizedResults[key] = newSlice
		}
	}
}

func ScanFileTask(filePath string) (map[string]interface{}, error) {
	dirPath := filepath.Dir(filePath)

	defer func() {
		if err := utils.SafeRemoveAll(dirPath); err != nil {
			logger.Error().Str("dir", dirPath).Err(err).Msg("failed to clean up scan directory")
		} else {
			logger.Debug().Str("dir", dirPath).Msg("cleaned up scan directory")
		}
	}()

	language := utils.DetectFileLanguage(filePath)
	if language == "" {
		err := errors.New("unable to detect file language")
		logger.Error().Str("file", filePath).Err(err).Msg("language detection failed")
		return map[string]interface{}{"status": "failed", "error": err.Error()}, err
	}

	categorizedResults, scanErrors, err := RunSimpleScan(filePath, language)
	if err != nil {
		logger.Error().Str("file", filePath).Err(err).Msg("scan failed")
		return map[string]interface{}{"status": "failed", "error": err.Error()}, err
	}
	if len(scanErrors) > 0 {
		categorizedResults["scan_errors"] = scanErrors
	}

	return categorizedResults, nil
}
