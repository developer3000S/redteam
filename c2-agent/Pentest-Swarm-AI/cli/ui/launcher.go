package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// LaunchConfig is the scan configuration the interactive launcher collects.
// When IsLab is true, Lab names a bundled target and Target is ignored.
//
// KeyConfigured is an input: when true the caller already has an API key
// available (config/env/keychain), so the launcher won't prompt for one.
// APIKey is an output: a key the user pasted into the launcher for a
// key-based provider (empty otherwise).
// LabChoice is a bundled practice target shown in the launcher's lab picker.
// The caller (cli) fills Labs from the lab registry so every registered target
// appears automatically.
type LabChoice struct {
	Name    string // --lab-target value
	Display string // human-facing name
	Note    string // optional heads-up (resources / first-run steps)
}

type LaunchConfig struct {
	IsLab bool
	Lab   string
	// Labs is the bundled-target list rendered in the picker. When empty the
	// launcher falls back to a built-in default (keeps tests/standalone use
	// working).
	Labs []LabChoice
	// Demos is the offline-demo target list (crapi/vampi/dvga/nodegoat) shown in
	// the launcher's "offline demo" picker. Demo (output) is true when the user
	// chose that target type; DemoTarget (output) is the chosen scenario key.
	Demos      []LabChoice
	Demo       bool
	DemoTarget string
	Target     string
	// Context is an optional path to a folder of the user's own material (prior
	// reports, tool output, codebase) to feed the swarm.
	Context    string
	Mode       string
	Provider   string
	Swarm      bool
	ActiveScan bool
	// LiveView selects how the running campaign is watched:
	//   "web"      → localhost web dashboard (default)
	//   "terminal" → full-screen terminal TUI (charts + live topology)
	//   "off"      → plain scrolling output
	LiveView string
	// BudgetUSD is a hard per-run spend cap. The swarm winds down when
	// cumulative LLM cost reaches it. 0 = no cap (used for local, free models).
	BudgetUSD     float64
	KeyConfigured bool
	APIKey        string
	// Jev false-positive filter. JevKeyConfigured (input) is true when a
	// TypeSafe key is already in the environment. JevEnabled + JevKey (outputs)
	// carry the user's choice back to the caller.
	JevKeyConfigured bool
	JevEnabled       bool
	JevAdaptive      bool
	JevKey           string
	// Status is an advisory readiness panel (Go, Docker, tools, …) rendered
	// at the top of the launcher. It never blocks: issues are shown as
	// messages, and the user can still launch.
	Status []StatusItem
}

// StatusItem is one line of the launcher's advisory readiness panel.
type StatusItem struct {
	Label  string
	OK     bool
	Detail string
}

// providerMeta describes each selectable provider: whether it authenticates
// with an API key, whether it's a "multi-model" mode (the swarm routes several
// models by task), and a one-line description shown under the picker.
type providerInfo struct {
	needsKey bool
	multi    bool // routes a mixture of models across agents (vs. one model)
	free     bool // local, no spend cap
	desc     string
}

var providerMeta = map[string]providerInfo{
	// Multi-model / local modes lead — the two most powerful ways to run.
	"together":   {true, true, false, "OPEN-WEIGHT — runs on Z.ai GLM-5.3-Flash (serverless), near-frontier exploitation reasoning at a Flash-tier price"},
	"openrouter": {true, true, false, "MULTI-MODEL gateway — 400+ models on one key; DeepSeek V4.1 Flash for bulk + GLM-5.3-Flash for exploitation, auto-fallback"},
	"ollama":     {false, false, true, "LOCAL — fully on your box, no key, no cost, air-gapped"},
	// Single-model cloud providers.
	"claude":     {true, false, false, "single model — Anthropic Claude, frontier quality; needs an API key"},
	"openai":     {true, false, false, "single model — OpenAI or any OpenAI-compatible endpoint; needs an API key"},
	"gemini":     {true, false, false, "single model — Google Gemini; needs an API key"},
	"lmstudio":   {false, false, true, "LOCAL — models via the LM Studio server, no key"},
	"orcarouter": {true, false, false, "gateway — OrcaRouter fronts many frontier models; needs an API key"},
	"musespark":  {true, false, false, "single model — Meta Muse Spark reasoning model (Meta Model API); needs an API key"},
	"bedrock":    {false, false, false, "AWS Bedrock — one Converse model (set --model, e.g. zai.glm-5) via an AWS profile or access keys, not an API key"},
}

// Live-view options: display labels + their canonical config values. The web
// dashboard and the terminal TUI coexist (the dashboard is a background HTTP
// server), so "both" is the default — you get :7777 in the browser AND the
// charted view in the terminal.
var (
	liveViewLabels = []string{"web + terminal", "web only", "terminal only", "off"}
	liveViewVals   = []string{"both", "web", "terminal", "off"}
)

func liveViewIndex(v string) int {
	if i := indexOf(liveViewVals, v); i >= 0 {
		return i
	}
	return 0 // default: both
}

func providerNeedsKeyUI(p string) bool {
	if info, ok := providerMeta[p]; ok {
		return info.needsKey
	}
	return true
}

func providerDesc(p string) string {
	if info, ok := providerMeta[p]; ok {
		return info.desc
	}
	return ""
}

// modeDesc is a one-line description of what a scan mode does, shown under the
// mode picker so the choice is self-explanatory.
func modeDesc(mode string) string {
	switch mode {
	case "manual":
		return "find & prove all vulnerabilities (general pentest)"
	case "bugbounty":
		return "reportable, deduped, severity-ranked findings for a submission"
	case "ctf":
		return "foothold → privilege escalation → capture flags"
	case "asm":
		return "attack-surface mapping only — recon, no exploitation"
	default:
		return ""
	}
}

// Launcher styles, drawn from the hero palette in banner.go so the
// interactive UI matches the README GIF identity (amber accent, agent
// purple, execute-green, cyan).
var (
	lsBrand = stAmber // accent / focus
	lsDim   = stFaint // tertiary
	lsLabel = stMuted // field labels
	lsVal   = stInk   // values
	lsBox   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(hPurple).Padding(1, 3)
	lsErr   = stRed                                  // validation errors
	lsWarn  = stAmberF                               // advisory "!" marks
	lsRule  = lipgloss.NewStyle().Foreground(hFaint) // thin dividers
)

// field focus indices. fAPIKey sits right after fProvider and is skipped
// during navigation when the chosen provider needs no key (or one is
// already configured).
const (
	fTargetType = iota
	fTargetOrLab
	fContext
	fMode
	fProvider
	fAPIKey
	fSwarm
	fActive
	fBudget
	fLiveView
	fJev
	fJevAdaptive
	fJevKey
	fLaunch
	fCount
)

// minBudgetUSD is the floor for the per-run spend cap on a paid provider.
// $2 comfortably covers a full run (~$1 typical) while capping runaway spend.
const minBudgetUSD = 2.0
const budgetStepUSD = 0.5

type launchModel struct {
	ti            textinput.Model
	tiKey         textinput.Model
	tiCtx         textinput.Model // optional context-folder path
	tType         int             // 0 = custom URL, 1 = bundled lab, 2 = offline demo
	labChoices    []LabChoice
	labIdx        int
	demoChoices   []LabChoice
	demoIdx       int
	modes         []string
	modeIdx       int
	providers     []string
	provIdx       int
	swarm         bool
	active        bool
	budget        float64
	liveIdx       int
	keyConfigured bool
	// Jev false-positive filter (off by default). tiJev holds the TypeSafe key
	// when the user opts in and none is already set in the environment.
	jevOn            bool
	jevAdaptive      bool
	tiJev            textinput.Model
	jevKeyConfigured bool
	status           []StatusItem
	width            int
	focus            int
	launched         bool
	err              string
}

// labDisplays returns the human-facing names for the picker row.
func (m launchModel) labDisplays() []string {
	out := make([]string, len(m.labChoices))
	for i, c := range m.labChoices {
		out[i] = c.Display
	}
	return out
}

// labName returns the --lab-target value for the current selection.
func (m launchModel) labName() string {
	if m.labIdx < 0 || m.labIdx >= len(m.labChoices) {
		return ""
	}
	return m.labChoices[m.labIdx].Name
}

// demoDisplays returns the human-facing names for the demo picker row.
func (m launchModel) demoDisplays() []string {
	out := make([]string, len(m.demoChoices))
	for i, c := range m.demoChoices {
		out[i] = c.Display
	}
	return out
}

// demoName returns the --demo-target value for the current demo selection.
func (m launchModel) demoName() string {
	if m.demoIdx < 0 || m.demoIdx >= len(m.demoChoices) {
		return ""
	}
	return m.demoChoices[m.demoIdx].Name
}

// targetTypes is the set of target-type options offered. "offline demo" only
// appears when demo scenarios were supplied, so the toggle stays a 2-way on
// standalone/test use.
func (m launchModel) targetTypes() []string {
	t := []string{"custom URL", "bundled lab"}
	if len(m.demoChoices) > 0 {
		t = append(t, "offline demo")
	}
	return t
}

// demoSelected reports whether the "offline demo" target type is chosen.
func (m launchModel) demoSelected() bool {
	return m.tType == 2 && len(m.demoChoices) > 0
}

func indexOf(ss []string, v string) int {
	for i, s := range ss {
		if s == v {
			return i
		}
	}
	return -1
}

func newLaunchModel(providers []string, def LaunchConfig) launchModel {
	ti := textinput.New()
	ti.Placeholder = "http://localhost:8888"
	ti.SetValue(def.Target)
	ti.CharLimit = 240
	ti.Width = 46
	ti.Prompt = ""
	ti.Focus()

	tiKey := textinput.New()
	tiKey.Placeholder = "paste key (hidden)"
	tiKey.CharLimit = 400
	tiKey.Width = 46
	tiKey.Prompt = ""
	tiKey.EchoMode = textinput.EchoPassword
	tiKey.EchoCharacter = '•'

	tiJev := textinput.New()
	tiJev.Placeholder = "paste TypeSafe key (hidden)"
	tiJev.CharLimit = 400
	tiJev.Width = 46
	tiJev.Prompt = ""
	tiJev.EchoMode = textinput.EchoPassword
	tiJev.EchoCharacter = '•'

	tiCtx := textinput.New()
	tiCtx.Placeholder = "path to a folder — prior reports, tool output, code"
	tiCtx.SetValue(def.Context)
	tiCtx.CharLimit = 1024
	tiCtx.Width = 46
	tiCtx.Prompt = ""

	if len(providers) == 0 {
		providers = []string{"together", "openrouter", "ollama", "claude", "openai", "gemini", "lmstudio", "orcarouter", "bedrock"}
	}
	modes := []string{"manual", "bugbounty", "ctf", "asm"}
	labChoices := def.Labs
	if len(labChoices) == 0 {
		// Fallback for standalone/test use; the cli caller normally supplies the
		// full registry so every bundled lab appears.
		labChoices = []LabChoice{
			{Name: "juiceshop", Display: "juiceshop"}, {Name: "crapi", Display: "crapi"},
			{Name: "vampi", Display: "vampi"}, {Name: "dvga", Display: "dvga"},
		}
	}
	mi := indexOf(modes, def.Mode)
	if mi < 0 {
		mi = 0
	}
	pi := indexOf(providers, def.Provider)
	if pi < 0 {
		pi = 0
	}
	return launchModel{
		ti: ti, tiKey: tiKey, tiJev: tiJev, tiCtx: tiCtx, tType: 0, labChoices: labChoices, labIdx: 0,
		demoChoices: def.Demos, demoIdx: 0, modes: modes, modeIdx: mi,
		providers: providers, provIdx: pi, swarm: def.Swarm, active: def.ActiveScan,
		budget: budgetOrDefault(def.BudgetUSD), liveIdx: liveViewIndex(def.LiveView),
		keyConfigured: def.KeyConfigured, jevKeyConfigured: def.JevKeyConfigured, status: def.Status, focus: 0,
	}
}

// jevKeyFieldActive reports whether the Jev key field should show + be
// focusable: the filter is on and no TypeSafe key is already in the environment.
func (m launchModel) jevKeyFieldActive() bool {
	return (m.jevOn || m.jevAdaptive) && !m.jevKeyConfigured
}

func budgetOrDefault(v float64) float64 {
	if v < minBudgetUSD {
		return minBudgetUSD
	}
	return v
}

func (m launchModel) Init() tea.Cmd { return textinput.Blink }

// keyFieldActive reports whether the API-key field should be shown and
// focusable: the selected provider needs a key and none is configured yet.
func (m launchModel) keyFieldActive() bool {
	// An offline demo needs no provider/key — it replays locally.
	if m.demoSelected() {
		return false
	}
	return providerNeedsKeyUI(m.providers[m.provIdx]) && !m.keyConfigured
}

func (m launchModel) editingText() bool {
	return (m.focus == fTargetOrLab && m.tType == 0) ||
		m.focus == fContext ||
		(m.focus == fAPIKey && m.keyFieldActive()) ||
		(m.focus == fJevKey && m.jevKeyFieldActive())
}

func (m *launchModel) refocus() {
	m.ti.Blur()
	m.tiKey.Blur()
	m.tiJev.Blur()
	m.tiCtx.Blur()
	switch {
	case m.focus == fTargetOrLab && m.tType == 0:
		m.ti.Focus()
	case m.focus == fContext:
		m.tiCtx.Focus()
	case m.focus == fAPIKey && m.keyFieldActive():
		m.tiKey.Focus()
	case m.focus == fJevKey && m.jevKeyFieldActive():
		m.tiJev.Focus()
	}
}

func (m *launchModel) move(d int) {
	for i := 0; i < fCount; i++ {
		m.focus = (m.focus + d + fCount) % fCount
		if m.focus == fAPIKey && !m.keyFieldActive() {
			continue // skip the hidden provider key field
		}
		if m.focus == fJevKey && !m.jevKeyFieldActive() {
			continue // skip the hidden Jev key field
		}
		break
	}
	m.refocus()
}

func (m *launchModel) adjust(d int) {
	switch m.focus {
	case fTargetType:
		m.tType = (m.tType + 1) % len(m.targetTypes())
		m.refocus()
	case fTargetOrLab:
		if m.tType == 1 {
			m.labIdx = (m.labIdx + d + len(m.labChoices)) % len(m.labChoices)
		} else if m.demoSelected() {
			m.demoIdx = (m.demoIdx + d + len(m.demoChoices)) % len(m.demoChoices)
		}
	case fMode:
		m.modeIdx = (m.modeIdx + d + len(m.modes)) % len(m.modes)
	case fProvider:
		m.provIdx = (m.provIdx + d + len(m.providers)) % len(m.providers)
		m.refocus() // key field may appear/disappear with the new provider
	case fSwarm:
		m.swarm = !m.swarm
	case fActive:
		m.active = !m.active
	case fBudget:
		m.budget += float64(d) * budgetStepUSD
		if m.budget < minBudgetUSD {
			m.budget = minBudgetUSD
		}
	case fLiveView:
		m.liveIdx = (m.liveIdx + d + len(liveViewLabels)) % len(liveViewLabels)
	case fJev:
		m.jevOn = !m.jevOn
		m.refocus() // the key field appears/disappears with the toggle
	case fJevAdaptive:
		m.jevAdaptive = !m.jevAdaptive
		m.refocus() // the key field appears/disappears with the toggle
	}
}

// budgetApplies reports whether a spend cap is meaningful for the chosen
// provider — local models (ollama/lmstudio) are free, so it's shown as n/a.
// Bedrock is paid but authenticates with AWS credentials, not an API key.
func (m launchModel) budgetApplies() bool {
	prov := m.providers[m.provIdx]
	if info, ok := providerMeta[prov]; ok {
		return !info.free
	}
	return true
}

func (m launchModel) updateActiveInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch m.focus {
	case fAPIKey:
		m.tiKey, cmd = m.tiKey.Update(msg)
	case fJevKey:
		m.tiJev, cmd = m.tiJev.Update(msg)
	case fContext:
		m.tiCtx, cmd = m.tiCtx.Update(msg)
	default:
		m.ti, cmd = m.ti.Update(msg)
	}
	return m, cmd
}

func (m launchModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if ws, ok := msg.(tea.WindowSizeMsg); ok {
		m.width = ws.Width
		return m, nil
	}
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "ctrl+c", "esc":
			return m, tea.Quit
		case "tab", "down":
			m.move(1)
			return m, nil
		case "shift+tab", "up":
			m.move(-1)
			return m, nil
		case "enter":
			if m.tType == 0 && strings.TrimSpace(m.ti.Value()) == "" {
				m.err = "enter a target URL first"
				m.focus = fTargetOrLab
				m.refocus()
				return m, nil
			}
			if m.keyFieldActive() && strings.TrimSpace(m.tiKey.Value()) == "" {
				m.err = "paste your " + m.providers[m.provIdx] + " API key (or pick a local provider like ollama)"
				m.focus = fAPIKey
				m.refocus()
				return m, nil
			}
			if m.jevKeyFieldActive() && strings.TrimSpace(m.tiJev.Value()) == "" {
				m.err = "paste your TypeSafe (Jev) key, or turn the Jev filter off"
				m.focus = fJevKey
				m.refocus()
				return m, nil
			}
			m.launched = true
			return m, tea.Quit
		}
		// While editing a text field, route printable keys / left-right /
		// space to that field so the user can type freely.
		if m.editingText() {
			return m.updateActiveInput(msg)
		}
		switch key.String() {
		case "left":
			m.adjust(-1)
			return m, nil
		case "right":
			m.adjust(1)
			return m, nil
		case " ":
			// Space toggles the boolean fields (swarm / active scan / Jev).
			if m.focus == fSwarm || m.focus == fActive || m.focus == fJev || m.focus == fJevAdaptive {
				m.adjust(1)
			}
			return m, nil
		}
	}
	return m, nil
}

func toggle(on bool) string {
	if on {
		return stGreen.Render("● on")
	}
	return lsDim.Render("○ off")
}

func (m launchModel) sel(options []string, idx int) string {
	return lsDim.Render("‹ ") + lsVal.Render(options[idx]) + lsDim.Render(" ›")
}

func (m launchModel) View() string {
	row := func(idx int, label, val string) string {
		cursor := "  "
		lbl := lsLabel.Render(label)
		if m.focus == idx {
			cursor = lsBrand.Render("▸ ")
			lbl = lsBrand.Render(label)
		}
		return cursor + padRight(lbl, 22) + val
	}

	const formW = 52
	var b strings.Builder

	// Advisory readiness panel — never blocks; just tells the user what's
	// ready and what isn't. They can launch regardless.
	if len(m.status) > 0 {
		for _, s := range m.status {
			mark := stGreen.Render("✓")
			if !s.OK {
				mark = lsWarn.Render("!")
			}
			b.WriteString("  " + mark + " " + padRight(lsLabel.Render(s.Label), 16) + lsDim.Render(s.Detail) + "\n")
		}
	}
	b.WriteString(lsRule.Render(strings.Repeat("─", formW)) + "\n")

	// Target
	b.WriteString(row(fTargetType, "Target type", m.sel(m.targetTypes(), m.tType)) + "\n")
	switch {
	case m.tType == 0:
		field := m.ti.View()
		if m.focus != fTargetOrLab {
			field = lsVal.Render(orPlaceholder(m.ti.Value(), "https://app.acme.com"))
		}
		b.WriteString(row(fTargetOrLab, "Target(s)", field) + "\n")
		if m.focus == fTargetOrLab {
			b.WriteString("    " + lsDim.Render("one target, or comma-separate several to scan them as a batch") + "\n")
		}
	case m.demoSelected():
		b.WriteString(row(fTargetOrLab, "Demo target", m.sel(m.demoDisplays(), m.demoIdx)) + "\n")
		b.WriteString("    " + lsDim.Render("offline replay · no network, no key · real, known vulns") + "\n")
		if note := m.demoChoices[m.demoIdx].Note; note != "" {
			b.WriteString("    " + lsDim.Render(note) + "\n")
		}
	default: // bundled lab
		b.WriteString(row(fTargetOrLab, "Lab target", m.sel(m.labDisplays(), m.labIdx)) + "\n")
	}

	// Context: a folder of the user's own material (prior reports, tool output,
	// code) the swarm ingests to inform the run.
	ctxField := m.tiCtx.View()
	if m.focus != fContext {
		ctxField = lsVal.Render(orPlaceholder(m.tiCtx.Value(), "optional — folder path"))
	}
	b.WriteString(row(fContext, "Context", ctxField) + "\n")
	if m.focus == fContext {
		b.WriteString("    " + lsDim.Render("prior pentest reports, tool output (nmap/nuclei/Burp), or a codebase") + "\n")
	}

	b.WriteString(row(fMode, "Scan mode", m.sel(m.modes, m.modeIdx)) + "\n")
	if d := modeDesc(m.modes[m.modeIdx]); d != "" {
		b.WriteString("    " + lsDim.Render(d) + "\n")
	}

	// Provider + its one-line description, and (when needed) a key field. On
	// wide terminals the right-hand info column carries the full provider
	// explainer, so skip the inline description here to avoid duplication.
	wide := m.width >= 104
	prov := m.providers[m.provIdx]
	b.WriteString(row(fProvider, "AI provider", m.sel(m.providers, m.provIdx)) + "\n")
	if d := providerDesc(prov); d != "" && !wide {
		b.WriteString("    " + lsDim.Render(truncateStr(d, formW-4)) + "\n")
	}
	switch {
	case m.keyFieldActive():
		field := m.tiKey.View()
		if m.focus != fAPIKey {
			field = lsVal.Render(orPlaceholder(maskLen(m.tiKey.Value()), "paste key (hidden)"))
		}
		b.WriteString(row(fAPIKey, "API key", field) + "\n")
	case providerNeedsKeyUI(prov) && m.keyConfigured:
		b.WriteString("    " + lsDim.Render("using your configured API key") + "\n")
	}

	// Toggles
	b.WriteString(row(fSwarm, "Swarm engine", toggle(m.swarm)) + "\n")
	b.WriteString(row(fActive, "Active scan", toggle(m.active)) + "\n")
	// Spend cap — a hard killswitch on cost so an autonomous run can't burn
	// hundreds of dollars. n/a for local (free) models.
	budgetVal := lsDim.Render("‹ ") + lsVal.Render(fmt.Sprintf("$%.2f", m.budget)) + lsDim.Render(" ›")
	if !m.budgetApplies() {
		budgetVal = lsDim.Render("no cost — local model")
	}
	b.WriteString(row(fBudget, "Spend cap", budgetVal) + "\n")
	if m.focus == fBudget && m.budgetApplies() {
		b.WriteString("    " + lsDim.Render(fmt.Sprintf("stops the swarm at $%.2f · min $%.0f · ←/→ to adjust", m.budget, minBudgetUSD)) + "\n")
	}
	b.WriteString(row(fLiveView, "Live view", m.sel(liveViewLabels, m.liveIdx)) + "\n")
	// Jev false-positive filter — a fast, cheap final pass that drops findings
	// TypeSafe's Jev model is confident are noise. Off by default.
	b.WriteString(row(fJev, "Jev FP filter", toggle(m.jevOn)) + "\n")
	if m.jevOn && m.focus == fJev {
		b.WriteString("    " + lsDim.Render("final false-positive reduction via TypeSafe's Jev model") + "\n")
	}
	// Adaptive attack-path scoring — Jev scores the swarm's candidate attack
	// strategies in real time and pursues the best first. Shares the key. Off by default.
	b.WriteString(row(fJevAdaptive, "Jev adaptive scoring", toggle(m.jevAdaptive)) + "\n")
	if m.jevAdaptive && m.focus == fJevAdaptive {
		b.WriteString("    " + lsDim.Render("Jev scores attack strategies live; swarm pursues the best first") + "\n")
	}
	switch {
	case m.jevKeyFieldActive():
		field := m.tiJev.View()
		if m.focus != fJevKey {
			field = lsVal.Render(orPlaceholder(maskLen(m.tiJev.Value()), "paste TypeSafe key (hidden)"))
		}
		b.WriteString(row(fJevKey, "TypeSafe key", field) + "\n")
	case (m.jevOn || m.jevAdaptive) && m.jevKeyConfigured:
		b.WriteString("    " + lsDim.Render("using your configured TypeSafe key") + "\n")
	}
	b.WriteString(lsRule.Render(strings.Repeat("─", formW)) + "\n")

	launch := "  " + lsDim.Render("▶ LAUNCH ATTACK")
	if m.focus == fLaunch {
		launch = lsBrand.Render("▸ ▶ LAUNCH ATTACK")
	}
	b.WriteString(launch + "\n")
	if m.err != "" {
		b.WriteString("\n" + lsErr.Render("✕ "+m.err) + "\n")
	}
	b.WriteString("\n" + lsDim.Render("↑/↓ move · ←/→ change · space toggle · enter launch · esc cancel"))
	form := b.String()

	// Wide terminals: fill the space with the banner spanning the top and a
	// right-hand info column beside the form (provider explainer + swarm art).
	// Narrow terminals fall back to the original single stacked column.
	if wide {
		boxTotal := m.width - 2
		if boxTotal > 140 {
			boxTotal = 140
		}
		contentW := boxTotal - 8 // lsBox padding(1,3)=6 + border=2
		infoW := contentW - formW - 3
		if infoW < 26 {
			infoW = 26
		}
		cols := lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.NewStyle().Width(formW).Render(form),
			"   ",
			m.infoPanel(infoW))
		body := Banner(contentW) + "\n\n" + cols
		return lsBox.Width(contentW).Render(body) + "\n"
	}
	return lsBox.Render(Banner(m.width)+"\n\n"+form) + "\n"
}

// infoPanel is the right-hand column shown on wide terminals: it explains the
// selected provider (calling out the multi-model routing mode), sketches what
// happens on launch, and shows the swarm constellation for flavor. Paragraphs
// are wrapped AND colored in a single lipgloss pass (Width+Foreground on plain
// text) so the wrap never breaks an ANSI span — the caller must NOT re-wrap.
func (m launchModel) infoPanel(w int) string {
	para := lipgloss.NewStyle().Width(w).Foreground(hFaint) // wrapped dim text
	prov := m.providers[m.provIdx]
	info := providerMeta[prov]
	var b strings.Builder

	b.WriteString(stCyan.Render("PROVIDER") + "  " + stInk.Render(prov) + "\n")
	b.WriteString(para.Render(providerDesc(prov)) + "\n")
	if info.multi {
		b.WriteString("\n" + stAmber.Render("◆ MULTI-MODEL MODE") + "\n")
		bulk, reasoner, gateway := "Llama", "GLM-5.3-Flash", "Together AI"
		if prov == "openrouter" {
			bulk, reasoner, gateway = "DeepSeek V4.1 Flash", "GLM-5.3-Flash", "OpenRouter (400+ models, auto-fallback)"
		}
		b.WriteString(para.Render(
			"The swarm auto-selects and routes several models by task — "+
				"a cheap fast model ("+bulk+") for recon & reporting, a stronger "+
				"reasoner ("+reasoner+") for classification & exploitation — for "+
				"maximum impact per dollar via "+gateway+". One key, many models.") + "\n")
	} else if providerNeedsKeyUI(prov) {
		b.WriteString(para.Render("Single model — every agent shares it. For a task-routed mixture, pick Together AI or OpenRouter.") + "\n")
	}

	b.WriteString("\n" + stCyan.Render("ON LAUNCH") + "\n")
	b.WriteString(para.Render(
		"Recon maps the surface, the swarm coordinates through a shared "+
			"blackboard, exploit fans out into concurrent probes, and findings "+
			"are graded live — in the terminal and at localhost:7777.") + "\n")

	b.WriteString("\n" + swarmConstellation())
	return b.String()
}

func padRight(s string, n int) string {
	// lipgloss-rendered strings carry ANSI; pad by visible width.
	w := lipgloss.Width(s)
	if w >= n {
		return s + "  "
	}
	return s + strings.Repeat(" ", n-w)
}

func orPlaceholder(v, ph string) string {
	if strings.TrimSpace(v) == "" {
		return lsDim.Render(ph)
	}
	return v
}

// maskLen renders a key as bullets so a blurred key field still shows that
// something was entered, without revealing it.
func maskLen(v string) string {
	if v == "" {
		return ""
	}
	n := len(v)
	if n > 24 {
		n = 24
	}
	return strings.Repeat("•", n)
}

// budgetForResult returns the spend cap to apply: the chosen budget for a
// paid provider, or 0 (no cap) for a local/free model.
func budgetForResult(m launchModel) float64 {
	if !m.budgetApplies() {
		return 0
	}
	return m.budget
}

// RunLauncher shows the interactive launcher and returns the chosen config.
// The bool is false if the user canceled (esc / ctrl-c).
func RunLauncher(providers []string, def LaunchConfig) (LaunchConfig, bool, error) {
	m := newLaunchModel(providers, def)
	res, err := tea.NewProgram(m).Run()
	if err != nil {
		return LaunchConfig{}, false, err
	}
	fm, ok := res.(launchModel)
	if !ok || !fm.launched {
		return LaunchConfig{}, false, nil
	}
	prov := fm.providers[fm.provIdx]
	apiKey := ""
	if providerNeedsKeyUI(prov) {
		apiKey = strings.TrimSpace(fm.tiKey.Value())
	}
	return LaunchConfig{
		IsLab:       fm.tType == 1,
		Lab:         fm.labName(),
		Demo:        fm.demoSelected(),
		DemoTarget:  fm.demoName(),
		Target:      strings.TrimSpace(fm.ti.Value()),
		Context:     strings.TrimSpace(fm.tiCtx.Value()),
		Mode:        fm.modes[fm.modeIdx],
		Provider:    prov,
		Swarm:       fm.swarm,
		ActiveScan:  fm.active,
		LiveView:    liveViewVals[fm.liveIdx],
		BudgetUSD:   budgetForResult(fm),
		APIKey:      apiKey,
		JevEnabled:  fm.jevOn,
		JevAdaptive: fm.jevAdaptive,
		JevKey:      strings.TrimSpace(fm.tiJev.Value()),
	}, true, nil
}
