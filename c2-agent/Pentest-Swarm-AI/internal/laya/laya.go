// Package laya is a tiny client for the offline "System One" decision model
// (e.g. Laya) served on the operator's own machine. The decision model is
// NOT an LLM chat — it takes state + typed questions and returns
// probabilistic decisions in a single parallel pass, far faster and cheaper
// than a chat model. It supports the three System One question types, each
// with one goal:
//
//   - noul (P(statement is true), 0→1): the final false-positive filter over
//     graded findings ("is this a real, exploitable vulnerability?"),
//     adaptive per-path strategy scoring ("is pursuing this strategy RIGHT
//     NOW the highest-value move?"), and local model routing ("is this model
//     the best local candidate for this task?").
//   - choice (pick one option from a list): ranking the whole candidate
//     attack-path set jointly ("which path should the swarm attempt next?"),
//     and ordering the report's attack-graph paths.
//   - score (rate the state on an ordered rubric): false-positive
//     verification over generated PoCs (0 = confirmed noise … 4 = confirmed
//     real/reproduced).
//
// Two backends serve the same decision contract:
//
//   - "ollama" (default): Ollama exposes the typed /v1/systemone contract
//     natively for pulled decision models (default endpoint
//     http://localhost:11434/v1/systemone).
//   - "llamacpp": llama.cpp's llama-server. Builds that serve a decision
//     model (e.g. ggml-org/Laya-GGUF) expose the typed /v1/systemone
//     contract natively themselves — and REFUSE text generation
//     ("use /v1/systemone") — so the client talks that native contract
//     directly, auto-detected on the first call and cached. Older builds
//     (or a plain text .gguf served under the same backend) have no such
//     route, so the client then TRANSLATES the typed questions onto
//     /v1/chat/completions — the same .gguf (laya.gguf) served next to the
//     swarm's chat model (qwencybersec.gguf) on a CPU-only box where Ollama
//     is too heavy. Batches ask for one JSON object mapping ids to their
//     typed answers (a number for noul/score, a selection for choice);
//     parsing is defensive because tiny quants ramble, and errors fail OPEN
//     upstream (findings are kept, never dropped on a hiccup).
//
// Because the decision model has its own typed contract (not an OpenAI
// chat product), it can't ride the existing provider path — hence this
// small dedicated client. Everything runs locally: no API key, no cloud.

package laya

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decision"
)

const (
	// Default endpoint is the local system one evaluation endpoint ollama
	// exposes for pulled decision models (e.g.,'laya')
	DefaultEndpoint = "http://localhost:11434/v1/systemone"

	// DefaultLlamaCppEndpoint is llama-server's base URL — the llama.cpp
	// backend talks the native /v1/systemone contract on it when the build
	// serves a decision model, and falls back to the /v1/chat/completions
	// translation otherwise (auto-detected, once, per client).
	DefaultLlamaCppEndpoint = "http://localhost:8080"
	// DefaultModel is the decision model the offline launcher provisions via
	// 'ollama pull laya' (or 'llama-server -m laya.gguf' on the llama.cpp
	// backend).
	DefaultModel = "laya"
	// EnvEndpoint overrides DefaultEndpoint without a flag (e.g. inside Docker
	// or for a differently-portored Ollama / LM Studio-style server).
	EnvEndpoint = "LAYA_ENDPOINT"
	// EnvModel overrides DefaultModel without a flag.
	EnvModel = "LAYA_MODEL"
	// EnvBackend picks the serving backend without a flag ("ollama" or
	// "llamacpp").
	EnvBackend = "LAYA_BACKEND"
	// maxQuestionsPerRequest keeps each request well under the decision
	// model's context by batching a bounded number of items per call.
	maxQuestionsPerRequest = 16
	// llamacppMaxQuestions is the smaller per-request batch for the llama.cpp
	// backend: a tiny quant must emit one consistent JSON object, and fewer
	// ids per pass keeps that reliable on 8 GB CPU rigs.
	llamacppMaxQuestions = 8
	llamacppMaxTokens    = 1024
	// maxAuditCapture caps how much of a request state / raw reply text is
	// copied verbatim into an audit record — full fidelity for real payloads,
	// with a bounded worst case for pathological inputs.
	maxAuditCapture = 16384
)

// Backend names. Both talk the native /v1/systemone contract; under
// BackendLlamaCpp the client auto-detects whether llama-server serves a
// decision model natively or needs the chat-completions translation.
const (
	BackendOllama   = "ollama"
	BackendLlamaCpp = "llamacpp"
)

// normalizeBackend maps accepted spellings onto a backend constant.
// Unknown/empty → "" (caller decides the default).
func normalizeBackend(backend string) string {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case BackendOllama:
		return BackendOllama
	case "llamacpp", "llama.cpp", "llama-cpp":
		return BackendLlamaCpp
	}
	return ""
}

// resolveBackend picks the backend: explicit value first, then env, then
// Ollama (the historical default).
func resolveBackend(explicit string) string {
	if b := normalizeBackend(explicit); b != "" {
		return b
	}
	if b := normalizeBackend(os.Getenv(EnvBackend)); b != "" {
		return b
	}
	return BackendOllama
}

// llamacppNormalizeEndpoint base-fies an operator-provided llama-server
// URL: strips a trailing slash and any /v1 (or /v1/systemone) suffix, since
// paths are built with the version prefix in this package too.
func llamacppNormalizeEndpoint(endpoint string) string {
	e := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	for _, suffix := range []string{"/v1/systemone", "/v1"} {
		if strings.HasSuffix(e, suffix) {
			e = e[:len(e)-len(suffix)]
			break
		}
	}
	return strings.TrimRight(e, "/")
}

// llama-server route capability (llamacpp backend): whether THIS server
// speaks the typed /v1/systemone contract (a decision-model build) or only
// text generation (the chat-completions translation fallback). Probed with
// the first llama.cpp call and cached for the rest of the process.
const (
	routeUnknown = 0 // not probed yet
	routeNative  = 1 // POST /v1/systemone works → use the native contract
	routeMissing = 2 // no such route → use the chat translation
)

// Client talks to the offline System One decision model API (Ollama- or
// llama.cpp-served). The *In fields hold the operator's raw inputs; endpoint,
// model, and backend are resolved once in New (explicit > env > default).
type Client struct {
	endpoint string
	model    string
	backend  string
	hc       *http.Client
	rec      *decision.Recorder // usage telemetry (nil → decision.Default())

	// routeMu guards nativeRoute for concurrent first-use probes on the
	// llamacpp backend (see the route* constants above).
	routeMu     sync.Mutex
	nativeRoute int

	endpointIn string // raw WithEndpoint input ("" = env/default)
	modelIn    string // raw WithModel input
	backendIn  string // raw WithBackend input
}

// Option configures a Client.
type Option func(*Client)

// WithEndpoint overrides the decision server endpoint. Empty keeps the
// resolved default (LAYA_ENDPOINT env, or the backend's default). On the
// llamacpp backend this is the llama-server BASE URL (a trailing /v1 or
// /v1/systemone is trimmed away); on Ollama it is the full /v1/systemone URL.
func WithEndpoint(url string) Option {
	return func(c *Client) {
		c.endpointIn = url
	}
}

// WithHTTPClient overrides the HTTP client (timeouts, transport, tests).
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.hc = h
		}
	}
}

// WithModel overrides the Ollama-pulled decision model id (e.g. "laya").
// Empty keeps the resolved default (LAYA_MODEL env or DefaultModel).
func WithModel(model string) Option {
	return func(c *Client) {
		c.modelIn = model
	}
}

// WithBackend picks the serving backend: BackendOllama (native
// /v1/systemone, the default) or BackendLlamaCpp (llama-server — the native
// /v1/systemone contract when the build serves a decision model, a
// chat-completions translation otherwise; auto-detected on the first call).
// Aliases "llama.cpp" and "llama-cpp" map onto BackendLlamaCpp. Empty keeps
// the resolved default (LAYA_BACKEND env or BackendOllama).
func WithBackend(backend string) Option {
	return func(c *Client) {
		c.backendIn = backend
	}
}

// WithRecorder overrides the usage-recorder this client reports each System
// One call to. Empty keeps the process-wide decision.Default() recorder.
func WithRecorder(rec *decision.Recorder) Option {
	return func(c *Client) {
		c.rec = rec
	}
}

// New builds an offline decision-model client. No API key: the whole point is
// that System One runs on this machine, like the swarm itself.
func New(opts ...Option) *Client {
	c := &Client{
		hc:  &http.Client{Timeout: 120 * time.Second}, // local inference can be slow on a cold first load
		rec: decision.Default(),
	}
	for _, o := range opts {
		o(c)
	}
	if c.rec == nil {
		c.rec = decision.Default()
	}
	// Resolution order (explicit > env > default), matching the field-specific
	// helpers the original client used.
	c.backend = resolveBackend(c.backendIn)
	c.endpoint = resolveEndpoint(c.endpointIn, c.backend)
	c.model = resolveModel(c.modelIn)
	return c
}

// Backend reports the serving backend ("ollama" or "llamacpp") — banners,
// milestones, and doctor output use it to name what's actually running.
func (c *Client) Backend() string { return c.backend }

// Name identifies this decision model ("laya" + the pulled model id) for
// events, scoreboards, and the usage dashboard.
func (c *Client) Name() string {
	if c.model == "" {
		return DefaultModel
	}
	return c.model
}

// Offline reports whether the model is served locally (true for laya; the
// hosted Jev is not).
func (c *Client) Offline() bool { return true }

// resolveEndpoint picks the endpoint for the chosen backend: explicit value
// first, then the LAYA_ENDPOINT env, then the backend default. Under the
// llamacpp backend the endpoint is a llama-server base URL and gets
// base-fied, so http://localhost:8080/v1 and even an Ollama-style full
// /v1/systemone URL work too.
func resolveEndpoint(explicit, backend string) string {
	if e := strings.TrimSpace(explicit); e != "" {
		if backend == BackendLlamaCpp {
			return llamacppNormalizeEndpoint(e)
		}
		return e
	}
	if v := os.Getenv(EnvEndpoint); v != "" {
		if backend == BackendLlamaCpp {
			return llamacppNormalizeEndpoint(v)
		}
		return v
	}
	if backend == BackendLlamaCpp {
		return DefaultLlamaCppEndpoint
	}
	return DefaultEndpoint
}

// resolveModel picks the model id: explicit value first, then env, then 'laya'.
func resolveModel(explicit string) string {
	if m := strings.TrimSpace(explicit); m != "" {
		return m
	}
	if v := os.Getenv(EnvModel); v != "" {
		return v
	}
	return DefaultModel
}

// ModelName returns the model id this client sends with every request.
func (c *Client) ModelName() string { return c.model }

// Endpoint returns the resolved decision-server URL (post backend-aware
// normalization) — preflight messages and doctor output point operators at
// exactly what would be tried.
func (c *Client) Endpoint() string { return c.endpoint }

// --- wire types (matches the /v1/systemone contract) ---
//
// The contract has three question types, each with one goal:
//
//	noul   — is this statement true?              answer: P(yes) in [0,1]
//	choice — choose one option from a list        answer: choice + confidence + probabilities
//	score  — rate the state on an ordered rubric  answer: expected score + confidence + probabilities
//
// A question's `criteria` field is polymorphic: an object of TRUE/FALSE text
// for noul, an object of choice-name → description for choice, or an ordered
// array of level descriptions for score. The custom marshaller below emits
// the right shape for the question type.

type criteria struct {
	True  string `json:"true"`
	False string `json:"false"`
}

type question struct {
	Type         string            `json:"type"`         // "noul" | "choice" | "score"
	Instructions string            `json:"instructions"` // what to decide/rate
	Criteria     *criteria         `json:"criteria,omitempty"`
	Choices      map[string]string `json:"-"` // choice: option name → description
	Levels       []string          `json:"-"` // score: ordered rubric levels (0..n)
}

// MarshalJSON emits the polymorphic `criteria` shape the native contract
// expects: noul → {true,false}; choice → {name: description}; score → [levels].
func (q question) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"type":         q.Type,
		"instructions": q.Instructions,
	}
	switch q.Type {
	case "choice":
		// A choice question requires criteria (at least one option).
		if len(q.Choices) > 0 {
			m["criteria"] = q.Choices
		}
	case "score":
		// A score question requires criteria (at least one level).
		if len(q.Levels) > 0 {
			m["criteria"] = q.Levels
		}
	default: // noul
		if q.Criteria != nil {
			m["criteria"] = q.Criteria
		}
	}
	return json.Marshal(m)
}

type sysOneRequest struct {
	State     string              `json:"state"`
	Model     string              `json:"model"`
	Questions map[string]question `json:"questions"`
}

type answer struct {
	Type          string             `json:"type"`
	Noul          float64            `json:"noul"` // P(yes), 0..1
	Choice        string             `json:"choice,omitempty"`
	Score         float64            `json:"score,omitempty"`
	Confidence    float64            `json:"confidence,omitempty"`
	Probabilities map[string]float64 `json:"probabilities,omitempty"`
	noulSet       bool               `json:"-"`
}

// UnmarshalJSON tolerates every answer shape the contract can return, plus
// the bare-probability shape some local servers emit:
//
//	{"type":"noul","noul":0.87}                                noul
//	{"type":"choice","choice":"calm","confidence":0.7,...}     choice
//	{"type":"score","score":1.7,"confidence":0.55,...}         score
//	0.87                                                       bare noul probability
func (a *answer) UnmarshalJSON(data []byte) error {
	var typed struct {
		Type          string             `json:"type"`
		Noul          json.RawMessage    `json:"noul"`
		Choice        string             `json:"choice"`
		Score         *float64           `json:"score"`
		Confidence    *float64           `json:"confidence"`
		Probabilities map[string]float64 `json:"probabilities"`
		Value         *float64           `json:"value"`
	}
	if err := json.Unmarshal(data, &typed); err == nil {
		a.Type = typed.Type
		a.Choice = typed.Choice
		a.Confidence = derefOr(typed.Confidence, 0)
		a.Probabilities = typed.Probabilities
		if typed.Score != nil {
			a.Score = *typed.Score
		}
		if len(typed.Noul) > 0 {
			var f float64
			if err := json.Unmarshal(typed.Noul, &f); err == nil {
				a.Noul, a.noulSet = f, true
				return nil
			}
			var b bool
			if err := json.Unmarshal(typed.Noul, &b); err == nil {
				a.Noul, a.noulSet = boolProb(b), true
				return nil
			}
			return fmt.Errorf("unsupported noul answer: %s", string(typed.Noul))
		}
		if typed.Value != nil {
			a.Noul, a.noulSet = *typed.Value, true
			return nil
		}
		// A typed choice/score answer is complete without a noul value.
		if a.Choice != "" || typed.Score != nil {
			return nil
		}
	}
	var bare float64
	if err := json.Unmarshal(data, &bare); err == nil {
		a.Noul, a.noulSet = bare, true
		return nil
	}
	return fmt.Errorf("unsupported answer shape: %s", string(data))
}

func derefOr(p *float64, fallback float64) float64 {
	if p == nil {
		return fallback
	}
	return *p
}

func boolProb(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// ChoiceResult is one choice question's answer: the selected option, the
// model's confidence, and the full probability distribution over the options.
type ChoiceResult struct {
	Choice        string
	Confidence    float64
	Probabilities map[string]float64
}

// ScoreResult is one score question's answer: the expected rubric level
// (0..Max, possibly fractional), confidence, and per-level probabilities.
type ScoreResult struct {
	Score         float64
	Max           float64 // highest level index = len(levels)-1
	Confidence    float64
	Probabilities map[string]float64
}

// FalsePositive is the 0..1 false-positive likelihood implied by a score
// answer: a top-rubric score (strongest real-vulnerability evidence) yields 0,
// the bottom level yields 1.
func (s ScoreResult) FalsePositive() float64 {
	if s.Max <= 0 {
		return 0
	}
	fp := 1 - s.Score/s.Max
	if fp < 0 {
		return 0
	}
	if fp > 1 {
		return 1
	}
	return fp
}

type sysOneResponse struct {
	Model   string            `json:"model"`
	Answers map[string]answer `json:"answers"`
	// Usage is reported by the local System One server when it has real token
	// counts (the live Ollama-served model does); nil → the recorder falls
	// back to its chars/4 estimate.
	Usage *sysOneUsage `json:"usage,omitempty"`
}

// sysOneUsage mirrors the optional "usage" block of a System One response.
type sysOneUsage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

// --- native-route per-question budgets ---
//
// The local System One server enforces small per-question limits on the
// native /v1/systemone contract (probed on Ollama serving 'laya'): each
// criteria option is capped at 48 tokens ("option 1 has N tokens; limit is
// 48"), and a question's instructions share a ~184-token budget with its
// criteria ("instructions with the question type have N tokens; limit is M
// with these options" — M shrinks as the criteria grow; instructions alone
// are capped at 174). One over-budget question fails the WHOLE pass with a
// 400, so every question is fitted before it is sent: criteria and
// instructions are trimmed tail-first (titles, severities, and model facts
// live at the head) to conservative estimates of the limits. The state is
// left alone — the server bounds it by truncation (~512 tokens), not a 400.
const (
	// criteriaOptionTokenLimit is the server's per-option criteria cap.
	criteriaOptionTokenLimit = 48
	// questionTokenBudget is the instructions+criteria budget a typed
	// question gets; instructionsWithoutCriteriaLimit applies when no
	// criteria are set.
	questionTokenBudget              = 184
	instructionsWithoutCriteriaLimit = 174
	// fitSafety trims to 80% of the estimated budget: the chars/4 token
	// estimate can undercount the server's tokenizer by ~20% on repetitive
	// text, so the fitter errs toward trimming slightly early, never late.
	fitSafety = 0.8
)

// estimateTokens approximates the server's token count for fitting purposes
// (chars/4, rounded up) — deliberately simple; fitSafety absorbs the drift.
func estimateTokens(s string) int {
	if s == "" {
		return 0
	}
	return (len(s) + 3) / 4
}

// fitChars converts a token budget into the char budget the fitter trims to.
// A floor keeps a degenerate tiny budget from squeezing a question to nothing.
func fitChars(tokens int) int {
	if tokens < 8 {
		tokens = 8
	}
	return int(float64(tokens)*fitSafety) * 4
}

// trimTail bounds s to maxChars, cutting on a whitespace boundary and marking
// the cut. The head goes first-class — finding titles, severities, and model
// facts lead their texts — so the tail is what gets dropped.
func trimTail(s string, maxChars int) string {
	if len(s) <= maxChars {
		return s
	}
	cut := maxChars
	for cut > 0 && s[cut-1] != ' ' && s[cut-1] != '\n' {
		cut--
	}
	if cut < maxChars/2 {
		cut = maxChars // no usable boundary: hard cut
	}
	return strings.TrimRight(s[:cut], " \n") + " …"
}

// fitQuestion trims one question into the native server's per-question
// budgets: criteria options first (their tokens come off the instructions
// budget), then the instructions to whatever budget remains. All three
// question shapes are fitted: noul TRUE/FALSE text, choice descriptions, and
// score rubric levels.
func fitQuestion(q question) question {
	limit := instructionsWithoutCriteriaLimit
	switch q.Type {
	case "choice":
		if len(q.Choices) > 0 {
			per := criteriaOptionTokenLimit
			if share := questionTokenBudget / len(q.Choices); share < per {
				per = share
			}
			used := 0
			out := make(map[string]string, len(q.Choices))
			for name, desc := range q.Choices {
				desc = trimTail(desc, fitChars(per))
				out[name] = desc
				used += estimateTokens(desc)
			}
			q.Choices = out
			limit = questionTokenBudget - used
		}
	case "score":
		if len(q.Levels) > 0 {
			per := criteriaOptionTokenLimit
			if share := questionTokenBudget / len(q.Levels); share < per {
				per = share
			}
			used := 0
			out := make([]string, len(q.Levels))
			for i, level := range q.Levels {
				out[i] = trimTail(level, fitChars(per))
				used += estimateTokens(out[i])
			}
			q.Levels = out
			limit = questionTokenBudget - used
		}
	default: // noul
		if q.Criteria != nil {
			q.Criteria = &criteria{
				True:  trimTail(q.Criteria.True, fitChars(criteriaOptionTokenLimit)),
				False: trimTail(q.Criteria.False, fitChars(criteriaOptionTokenLimit)),
			}
			limit = questionTokenBudget - estimateTokens(q.Criteria.True) - estimateTokens(q.Criteria.False)
		}
	}
	q.Instructions = trimTail(q.Instructions, fitChars(limit))
	return q
}

// fitRequest fits every question of a native-route request into the server's
// budgets (see fitQuestion).
func fitRequest(req sysOneRequest) sysOneRequest {
	for id, q := range req.Questions {
		req.Questions[id] = fitQuestion(q)
	}
	return req
}

// truePositiveQuestion frames a finding as a yes/no the noul primitive scores,
// with explicit criteria so the offline model knows exactly when to emit true.
// The preamble stays minimal: the native server caps each question's
// instructions at a small token budget (see fitQuestion), so every preamble
// token spent is a token of finding evidence lost to trimming.
func truePositiveQuestion(findingText string) question {
	return question{
		Type:         "noul",
		Instructions: "Candidate security finding from the swarm's scan:\n" + findingText,
		Criteria: &criteria{
			True:  "A real, exploitable vulnerability — a true positive.",
			False: "A false positive, duplicate, informational note, or scanner noise.",
		},
	}
}

// strategyQuestion frames one attack strategy as a yes/no the noul primitive
// scores: given the live campaign state, how likely is this strategy the best
// one to pursue aggressively (high probability of a real, high-impact result)?
// The preamble stays minimal — the native server's per-question instructions
// budget is small (see fitQuestion), so the strategy text gets the room.
func strategyQuestion(strategyText string) question {
	return question{
		Type:         "noul",
		Instructions: "Candidate attack strategy:\n" + strategyText,
		Criteria: &criteria{
			True:  "Pursuing this strategy right now is the highest-value move and deserves aggressive prioritization.",
			False: "Not the best move right now; the swarm should defer or ignore it.",
		},
	}
}

// TruePositiveProbabilities scores each finding's likelihood of being a real
// (true-positive) vulnerability. state is shared campaign context (e.g. the
// target); findings maps a caller-chosen id → the finding's descriptive text.
// It returns id → probability in [0,1]. Findings are batched to respect the
// decision model's context window. An error is returned only for transport/
// decoding failures — callers should fail OPEN (keep the finding) on error,
// never drop on a local hiccup.
func (c *Client) TruePositiveProbabilities(ctx context.Context, state string, findings map[string]string) (map[string]float64, error) {
	return c.score(ctx, state, findings, truePositiveQuestion)
}

// ScoreStrategies scores each candidate attack strategy for how worth pursuing
// it is given the live campaign state — the adaptive-attack-path scoring brain.
// state is the current campaign context (target, discoveries, step outcomes);
// strategies maps a caller-chosen id → a description of that attack path/chain.
// It returns id → score in [0,1] (higher = pursue more aggressively). Strategies
// are batched to respect the decision model's context window. An error is
// returned only for transport/decoding failures — callers should fail OPEN
// (fall back to a heuristic ranking), never stall the swarm on a hiccup.
func (c *Client) ScoreStrategies(ctx context.Context, state string, strategies map[string]string) (map[string]float64, error) {
	return c.score(ctx, state, strategies, strategyQuestion)
}

// modelQuestion frames one candidate local model as a yes/no the noul
// primitive scores: given the campaign state (which carries the task a swarm
// role must perform — ScoreModels folds it in), is this model the best choice
// from the local inventory for that task? facts is the candidate's plain-text
// description (name, parameters, quantization, tool support — see
// llm.LocalModel.Facts).
//
// The task deliberately rides in the shared state, NOT in the instructions:
// it is identical for every candidate in the pass, and repeating it per
// question overflowed the native server's small per-question instructions
// budget ("instructions with the question type have N tokens; limit is M")
// — a hard 400 for the whole batch.
func modelQuestion(facts string) question {
	return question{
		Type:         "noul",
		Instructions: "Candidate model: " + facts,
		Criteria: &criteria{
			True:  "Best local model for the task in the state: capable enough, tool calling when required, not oversized.",
			False: "A different local model fits better: too weak, missing a required capability, or oversized.",
		},
	}
}

// ScoreModels scores each candidate local model for how well it fits the task
// the swarm is about to run — the local model-routing brain (the offline
// analog of what the hosted Jev does for the Together-style mixtures: the
// decision model, not a hardcoded table, picks which model each task runs
// on). state is the campaign context; task describes the role's job;
// candidates maps model id → facts (see llm.LocalModel.Facts). It returns
// id → score in [0,1] (higher = better fit). Candidates are batched to
// respect the decision model's context window. An error is returned only for
// transport/decoding failures — callers should fail OPEN (fall back to a
// heuristic assignment), never stall the campaign on a hiccup.
//
// The task is folded into the state once (it is identical for every
// candidate) instead of being repeated inside each question's instructions —
// the native server's per-question budget is far too small for that (see
// modelQuestion).
func (c *Client) ScoreModels(ctx context.Context, state, task string, candidates map[string]string) (map[string]float64, error) {
	state = strings.TrimSpace(state) + "\n\nTask to assign the best local model for:\n" + strings.TrimSpace(task)
	return c.score(ctx, state, candidates, modelQuestion)
}

// Choose asks ONE choice question: "pick one option from this list". It is
// the System One primitive for a decision where the candidate set matters as
// a whole — e.g. "which attack path should the swarm attempt next?" — rather
// than scoring each candidate in isolation. The returned ChoiceResult carries
// the selected option, confidence, and the full distribution over every
// option (so callers can rank the whole list, not just read the winner).
func (c *Client) Choose(ctx context.Context, state, instructions string, choices map[string]string) (ChoiceResult, error) {
	if len(choices) == 0 {
		return ChoiceResult{}, nil
	}
	resp, err := c.evaluate(ctx, sysOneRequest{
		State:     state,
		Model:     c.model,
		Questions: map[string]question{"choice": {Type: "choice", Instructions: instructions, Choices: choices}},
	})
	if err != nil {
		return ChoiceResult{}, err
	}
	a, ok := resp.Answers["choice"]
	if !ok || (a.Choice == "" && len(a.Probabilities) == 0) {
		return ChoiceResult{}, fmt.Errorf("decision model returned no choice answer")
	}
	return ChoiceResult{Choice: a.Choice, Confidence: a.Confidence, Probabilities: a.Probabilities}, nil
}

// ChoosePaths ranks candidate attack paths with a choice question: "which of
// these paths should the swarm attempt next, given the live state?" It returns
// id → probability for every option the model scored, sorted by the caller.
// A missing distribution is an error so callers can fall back to per-path noul
// scoring or the heuristic rank instead of trusting a winner-only reply.
func (c *Client) ChoosePaths(ctx context.Context, state string, paths map[string]string) (map[string]float64, error) {
	if len(paths) == 0 {
		return map[string]float64{}, nil
	}
	choices := make(map[string]string, len(paths))
	for id, desc := range paths {
		choices[id] = strings.TrimSpace(desc)
	}
	res, err := c.Choose(ctx, state,
		"Which candidate attack path should the swarm attempt next? Choose the path with the highest probability of a real, high-impact result, adapting to the most recent attempt's outcome in the state.", choices)
	if err != nil {
		return nil, err
	}
	if len(res.Probabilities) == 0 {
		return nil, fmt.Errorf("decision model returned no choice probabilities")
	}
	out := make(map[string]float64, len(res.Probabilities))
	for id, p := range res.Probabilities {
		out[id] = p
	}
	return out, nil
}

// FalsePositiveRubric is the ordered rubric for score-based false-positive
// verification, from confirmed noise (0) to proof-confirmed real (4). The
// decision model returns an expected level on this scale; FalsePositive()
// converts it to a 0..1 false-positive score.
var FalsePositiveRubric = []string{
	"Confirmed false positive: evidence disproves it, or it is scanner/model noise.",
	"Likely false positive: weak or indirect evidence, not reproduced.",
	"Uncertain: plausible, but no concrete proof either way.",
	"Likely real: concrete evidence, but not independently reproduced.",
	"Confirmed real: a proof-of-concept, oracle, or execution result reproduced it against the target.",
}

// ScoreItems asks one score question per item against an ordered rubric: "rate
// this state on this scale". It is the System One primitive for graded
// judgments (quality/confidence/false-positive likelihood), as opposed to
// noul's yes/no or choice's pick-one. Items are batched like every other typed
// pass. The returned map is sparse: ids the model did not score are absent.
func (c *Client) ScoreItems(ctx context.Context, state string, items map[string]string, levels []string) (map[string]ScoreResult, error) {
	out := make(map[string]ScoreResult, len(items))
	if len(items) == 0 || len(levels) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(items))
	for id := range items {
		ids = append(ids, id)
	}
	batch := c.maxBatch()
	for start := 0; start < len(ids); start += batch {
		end := start + batch
		if end > len(ids) {
			end = len(ids)
		}
		qs := make(map[string]question, end-start)
		for _, id := range ids[start:end] {
			qs[id] = question{Type: "score", Instructions: items[id], Levels: levels}
		}
		resp, err := c.evaluate(ctx, sysOneRequest{State: state, Model: c.model, Questions: qs})
		if err != nil {
			return out, err
		}
		for id, a := range resp.Answers {
			if a.Type != "" && a.Type != "score" {
				continue
			}
			if a.Score == 0 && len(a.Probabilities) == 0 {
				continue
			}
			sr := ScoreResult{Score: a.Score, Max: float64(len(levels) - 1), Confidence: a.Confidence, Probabilities: a.Probabilities}
			out[id] = sr
		}
	}
	return out, nil
}

// FalsePositiveScores rates each finding (optionally with its PoC and run
// output folded into the text) on FalsePositiveRubric and returns the score
// answer per id. Callers turn ScoreResult into a 0..1 false-positive score
// with FalsePositive(). Fails OPEN: an error means "keep the finding".
func (c *Client) FalsePositiveScores(ctx context.Context, state string, findings map[string]string) (map[string]ScoreResult, error) {
	return c.ScoreItems(ctx, state, findings, FalsePositiveRubric)
}

// maxBatch is the per-request question batch size. The llama.cpp backend
// uses fewer ids per pass: a tiny quant must emit one consistent JSON
// object, and small batches keep that reliable on 8 GB CPU rigs.
func (c *Client) maxBatch() int {
	if c.backend == BackendLlamaCpp {
		return llamacppMaxQuestions
	}
	return maxQuestionsPerRequest
}

// score batches ids in stable chunks, builds one noul question per id, and
// collects the probabilities. shared by both scoring entry points.
func (c *Client) score(ctx context.Context, state string, items map[string]string, build func(string) question) (map[string]float64, error) {
	out := make(map[string]float64, len(items))
	if len(items) == 0 {
		return out, nil
	}

	idSlice := make([]string, 0, len(items))
	for id := range items {
		idSlice = append(idSlice, id)
	}
	batch := c.maxBatch()
	for start := 0; start < len(idSlice); start += batch {
		end := start + batch
		if end > len(idSlice) {
			end = len(idSlice)
		}
		qs := make(map[string]question, end-start)
		for _, id := range idSlice[start:end] {
			qs[id] = build(items[id])
		}
		resp, err := c.evaluate(ctx, sysOneRequest{State: state, Model: c.model, Questions: qs})
		if err != nil {
			return out, err
		}
		for id, a := range resp.Answers {
			out[id] = a.Noul
		}
	}
	return out, nil
}

func (c *Client) evaluate(ctx context.Context, req sysOneRequest) (*sysOneResponse, error) {
	if c.backend == BackendLlamaCpp {
		return c.llamacppEvaluate(ctx, req)
	}
	return c.postSystemOne(ctx, c.endpoint, req)
}

// postSystemOne posts one batched decision pass to the native /v1/systemone
// contract — used by the Ollama backend always, and by the llama.cpp backend
// when the build serves a decision model natively. Fails closed on
// transport/status/decode errors; the swarm callers fail OPEN on those.
func (c *Client) postSystemOne(ctx context.Context, url string, req sysOneRequest) (*sysOneResponse, error) {
	// The native contract caps each question (instructions + criteria, and
	// each criteria option alone); an over-budget question is a hard 400 for
	// the whole pass. Fit the payload BEFORE it is marshaled, sent, and
	// audited — the audit trail must show the request that actually went out.
	req = fitRequest(req)
	start := time.Now()
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.hc.Do(httpReq)
	if err != nil {
		err = fmt.Errorf("decision model request failed: %w", err)
		c.record(start, url, req, 0, err, nil)
		c.audit(start, "native", url, req, nil, "", nil, err)
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, readErr := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("decision model returned status %d", resp.StatusCode)
		c.record(start, url, req, len(raw), err, nil)
		// raw = the server's error body — exactly what the model side said.
		c.audit(start, "native", url, req, nil, string(raw), nil, err)
		return nil, err
	}
	var out sysOneResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		err = fmt.Errorf("decision model: decode response: %w", err)
		c.record(start, url, req, len(raw), err, nil)
		c.audit(start, "native", url, req, nil, string(raw), nil, err)
		return nil, err
	}
	// The audit trail keeps the typed per-id answers alongside the raw wire
	// body, so a record answers both "what did it decide?" and "what exactly
	// did the server send back?".
	c.record(start, url, req, len(raw), readErr, out.Usage)
	c.audit(start, "native", url, req, out.Answers, string(raw), out.Usage, readErr)
	return &out, nil
}

// record reports one observed System One call to the usage recorder — the
// input/output dashboard the operator watches ("is laya actually working?").
// Real token counts are used when the server reports them; otherwise tokens
// are estimated (chars/4). endpointURL is the exact URL the call hit. Never
// blocks the caller; a telemetry failure is silently ignored.
func (c *Client) record(start time.Time, endpointURL string, req sysOneRequest, outputBytes int, err error, usage *sysOneUsage) {
	if c.rec == nil {
		return
	}
	in, out := decision.EstimateTokens(len(req.State)+instructionChars(req)),
		decision.EstimateTokens(outputBytes)
	if usage != nil {
		if usage.InputTokens > 0 {
			in = usage.InputTokens
		}
		if usage.OutputTokens > 0 {
			out = usage.OutputTokens
		}
	}
	u := decision.Usage{
		Provider:     "laya",
		Model:        c.model,
		Endpoint:     endpointURL,
		Offline:      true,
		Questions:    len(req.Questions),
		InputTokens:  in,
		OutputTokens: out,
		LatencyMS:    time.Since(start).Milliseconds(),
		OK:           err == nil,
		Ts:           time.Now(),
	}
	if err != nil {
		u.Error = err.Error()
	}
	c.rec.Record(u)
}

// instructionChars sums the chars of every question's instructions + typed
// criteria — the bulk of the input blob after the short shared state.
func instructionChars(req sysOneRequest) int {
	n := 0
	for _, q := range req.Questions {
		n += len(q.Instructions)
		if q.Criteria != nil {
			n += len(q.Criteria.True) + len(q.Criteria.False)
		}
		for name, desc := range q.Choices {
			n += len(name) + len(desc)
		}
		for _, level := range q.Levels {
			n += len(level)
		}
	}
	return n
}

// audit writes ONE full-trace record of this System One call into the
// recorder's append-only audit store (decision-audit.jsonl, the trail served
// on the /laya dashboard): the exact state text + typed questions that went
// INTO the model, the raw reply text it produced, and the typed answer it
// gave per id — noul probability, selected choice + distribution, or rubric
// score + distribution. answers is keyed by question id (nil on a failed
// call); usage overrides the chars/4 token estimates when the server reports
// counts. Captures up to maxAuditCapture chars verbatim; never blocks or
// errors the caller.
func (c *Client) audit(start time.Time, route, url string, req sysOneRequest, answers map[string]answer, raw string, usage *sysOneUsage, err error) {
	if c.rec == nil {
		return
	}
	a := decision.SysOneAudit{
		Ts:           time.Now(),
		Provider:     "laya",
		Model:        c.model,
		Backend:      c.backend,
		Route:        route,
		Endpoint:     url,
		State:        auditCapture(req.State),
		Raw:          auditCapture(raw),
		OK:           err == nil,
		LatencyMS:    time.Since(start).Milliseconds(),
		InputTokens:  decision.EstimateTokens(len(req.State) + instructionChars(req)),
		OutputTokens: decision.EstimateTokens(len(raw)),
	}
	if err != nil {
		a.Error = err.Error()
	}
	if usage != nil {
		if usage.InputTokens > 0 {
			a.InputTokens = usage.InputTokens
		}
		if usage.OutputTokens > 0 {
			a.OutputTokens = usage.OutputTokens
		}
	}
	ids := make([]string, 0, len(req.Questions))
	for id := range req.Questions {
		ids = append(ids, id)
	}
	sort.Strings(ids) // stable order → the trail reads like the request did
	for _, id := range ids {
		q := req.Questions[id]
		aq := decision.SysOneAuditQuestion{
			ID:           id,
			Type:         q.Type,
			Instructions: q.Instructions,
		}
		if q.Criteria != nil {
			aq.Criteria = &decision.SysOneAuditCriteria{True: q.Criteria.True, False: q.Criteria.False}
		}
		if len(q.Choices) > 0 {
			if aq.Criteria == nil {
				aq.Criteria = &decision.SysOneAuditCriteria{}
			}
			aq.Criteria.Choices = q.Choices
		}
		if len(q.Levels) > 0 {
			if aq.Criteria == nil {
				aq.Criteria = &decision.SysOneAuditCriteria{}
			}
			aq.Criteria.Levels = q.Levels
			aq.Max = float64(len(q.Levels) - 1)
		}
		if ans, ok := answers[id]; ok {
			// Trust the question type when the server omits one; it is what
			// the answer shape was requested for.
			if aq.Type == "" {
				aq.Type = ans.Type
			}
			switch aq.Type {
			case "choice":
				if ans.Choice != "" {
					v := ans.Choice
					aq.Choice = &v
				}
				if ans.Confidence != 0 {
					v := ans.Confidence
					aq.Confidence = &v
				}
				if len(ans.Probabilities) > 0 {
					aq.Probabilities = ans.Probabilities
				}
			case "score":
				// A score of exactly 0 is a valid answer (bottom of the
				// rubric); accept it when probabilities came back too, and
				// otherwise only when the server typed the answer.
				if ans.Score != 0 || len(ans.Probabilities) > 0 || ans.Type == "score" {
					v := ans.Score
					aq.Score = &v
				}
				if ans.Confidence != 0 {
					v := ans.Confidence
					aq.Confidence = &v
				}
				if len(ans.Probabilities) > 0 {
					aq.Probabilities = ans.Probabilities
				}
			default: // noul
				if ans.noulSet {
					v := ans.Noul
					aq.Noul = &v
				}
			}
		}
		a.Questions = append(a.Questions, aq)
	}
	c.rec.Audit(a)
}

// auditCapture bounds a payload string copied into an audit record: verbatim
// up to maxAuditCapture, then truncated with a count so the trail never
// claims more than it kept.
func auditCapture(s string) string {
	if len(s) <= maxAuditCapture {
		return s
	}
	return s[:maxAuditCapture] + fmt.Sprintf(" …[truncated %d chars]", len(s)-maxAuditCapture)
}

// HealthCheck verifies the local endpoint/model with a single trivial noul
// question, so an unreachable server or an unpulled model fails fast in
// preflight (mirrors the LLM providers' HealthCheck). On the llamacpp
// backend this exercises the served contract — decision-model builds answer
// the native /v1/systemone route directly, older builds through the chat
// translation — proving server up, weights loaded, and the model actually
// replying with a scoreable answer.
func (c *Client) HealthCheck(ctx context.Context) error {
	_, err := c.evaluate(ctx, sysOneRequest{
		State: "health check",
		Model: c.model,
		Questions: map[string]question{"ping": {
			Type:         "noul",
			Instructions: "This is a health check.",
			Criteria: &criteria{
				True:  "The health check state is present.",
				False: "The health check state is absent.",
			},
		}},
	})
	return err
}

// --- llama.cpp backend: native route, or chat-completions translation ---

// llamacppEvaluate sends one batched System One pass to llama-server. A
// decision-model build (e.g. serving ggml-org/Laya-GGUF) exposes the typed
// /v1/systemone contract natively and REFUSES text generation, so the native
// route is tried first — the route probe carries the real payload, so a
// native server scores the batch in a single pass. When the native route is
// missing (404/405: an older llama.cpp, or a plain text .gguf served the same
// way), llama-server's chat-completions translation below kicks in — once,
// then the capability is cached for every later call.
func (c *Client) llamacppEvaluate(ctx context.Context, req sysOneRequest) (*sysOneResponse, error) {
	nativeURL := c.endpoint + "/v1/systemone"

	if c.llamacppRoute() == routeMissing {
		return c.llamacppChatEvaluate(ctx, req)
	}
	resp, err := c.postSystemOne(ctx, nativeURL, req)
	if err == nil {
		c.setLlamaCppRoute(routeNative)
		return resp, nil
	}
	if c.llamacppRoute() == routeUnknown && llamaRouteMissing(err) {
		c.setLlamaCppRoute(routeMissing)
		return c.llamacppChatEvaluate(ctx, req)
	}
	return nil, err // route present but the call failed: surface it, don't mask
}

// llamaRouteMissing reports whether a native-route POST failed because the
// route itself is absent — how llama-server answers /v1/systemone on builds
// (or models) without decision support — rather than a real server error.
func llamaRouteMissing(err error) bool {
	s := err.Error()
	return strings.Contains(s, "status 404") || strings.Contains(s, "status 405")
}

// llamacppRoute reads the cached llama-server route capability.
func (c *Client) llamacppRoute() int {
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	return c.nativeRoute
}

// setLlamaCppRoute caches the llama-server route capability (routeNative /
// routeMissing) so later calls skip the probe.
func (c *Client) setLlamaCppRoute(v int) {
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	c.nativeRoute = v
}

// llamacppChatRequest/Response are the minimal wire shape the package needs
// from llama-server's POST /v1/chat/completions (kept local rather than
// importing internal/llm — the decision client must stay dependency-light).
type llamacppChatRequest struct {
	Model       string                `json:"model"`
	Messages    []llamacppChatMessage `json:"messages"`
	MaxTokens   int                   `json:"max_tokens,omitempty"`
	Temperature float64               `json:"temperature"`
	Stream      bool                  `json:"stream"`
}

type llamacppChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type llamacppChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
	} `json:"usage"`
}

// llamacppSystemPrompt frames the decision-model pass: the model plays the
// typed System One scorer and must answer each question according to its type
// — noul probability, choice selection, or rubric score.
const llamacppSystemPrompt = "You are a System One decision model. You will be shown a state " +
	"and a numbered list of typed questions. Answer every question strictly against the state and " +
	"the criteria given:\n" +
	"- noul: return P(yes), the probability that the question's statement is true, between 0 and 1.\n" +
	"- choice: return the name of the best option from the listed choices.\n" +
	"- score: return the expected rubric level, an integer or fractional value between 0 and the " +
	"last level index.\n" +
	"Respond with ONLY a compact JSON object mapping each question id to its answer: a number for " +
	"noul/score, or {\"choice\":\"<name>\",\"confidence\":0..1} for choice. No prose, no " +
	"explanations, no code fences."

// llamacppChatEvaluate translates one batched System One pass into a single
// chat completion against llama-server, then re-parses the reply into the
// same answers map the native contract would have returned — the fallback
// path for older llama.cpp builds (or text models) that have no native
// /v1/systemone route. Kept compatible with the shared record() telemetry and
// the full-trace audit so the /laya dashboard says what happened AND shows
// what was asked and answered.
func (c *Client) llamacppChatEvaluate(ctx context.Context, req sysOneRequest) (*sysOneResponse, error) {
	start := time.Now()
	chatURL := c.endpoint + "/v1/chat/completions"

	body, err := json.Marshal(llamacppChatRequest{
		Model: c.model,
		Messages: []llamacppChatMessage{
			{Role: "system", Content: llamacppSystemPrompt},
			{Role: "user", Content: llamacppUserPrompt(req)},
		},
		MaxTokens:   llamacppMaxTokens,
		Temperature: 0,
		Stream:      false,
	})
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, chatURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.hc.Do(httpReq)
	if err != nil {
		err = fmt.Errorf("decision model request failed: %w", err)
		c.record(start, chatURL, req, 0, err, nil)
		c.audit(start, "chat", chatURL, req, nil, "", nil, err)
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, readErr := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("llama-server returned status %d", resp.StatusCode)
		c.record(start, chatURL, req, len(raw), err, nil)
		// raw = the server's error body (e.g. "use /v1/systemone").
		c.audit(start, "chat", chatURL, req, nil, string(raw), nil, err)
		return nil, err
	}

	var chat llamacppChatResponse
	if err := json.Unmarshal(raw, &chat); err != nil || len(chat.Choices) == 0 {
		err = fmt.Errorf("llama-server: decode chat response: %w", err)
		c.record(start, chatURL, req, len(raw), err, nil)
		c.audit(start, "chat", chatURL, req, nil, string(raw), nil, err)
		return nil, err
	}

	var usage *sysOneUsage
	if chat.Usage != nil && (chat.Usage.PromptTokens > 0 || chat.Usage.CompletionTokens > 0) {
		usage = &sysOneUsage{InputTokens: chat.Usage.PromptTokens, OutputTokens: chat.Usage.CompletionTokens}
	}

	// The audit trail pairs the parsed typed answers WITH the model's raw
	// reply — translation-path failures ("tiny quants rambling") become
	// visible instead of mysterious.
	reply := chat.Choices[0].Message.Content
	answers, err := llamacppParseTypedAnswers(reply, req.Questions)
	if err != nil {
		c.record(start, chatURL, req, len(raw), err, usage)
		c.audit(start, "chat", chatURL, req, nil, reply, usage, err)
		return nil, err
	}
	out := &sysOneResponse{Model: req.Model, Answers: answers}

	// Record with the REAL token counts llama-server reports (the recorder
	// falls back to the chars/4 estimate for the native path; here we have
	// harder numbers) — readErr only marks a truncated body. The audit trail
	// gets the parsed decisions + the raw reply text.
	c.record(start, chatURL, req, len(raw), readErr, usage)
	c.audit(start, "chat", chatURL, req, answers, reply, usage, readErr)
	return out, nil
}

// llamacppUserPrompt renders the typed questions in the exact shape the
// system prompt promises: state first, then one entry per question with its
// instructions and type-appropriate criteria, then the response format.
func llamacppUserPrompt(req sysOneRequest) string {
	ids := make([]string, 0, len(req.Questions))
	for id := range req.Questions {
		ids = append(ids, id)
	}
	sort.Strings(ids) // stable batches → easier to eyeball in the dashboard

	var b strings.Builder
	b.WriteString("STATE (the context every question is evaluated against):\n")
	b.WriteString(strings.TrimSpace(req.State))
	b.WriteString("\n\nQUESTIONS:\n")
	for _, id := range ids {
		q := req.Questions[id]
		b.WriteString("- [")
		b.WriteString(q.Type)
		b.WriteString("] ")
		b.WriteString(id)
		b.WriteString(":\n  instruction: ")
		b.WriteString(strings.TrimSpace(q.Instructions))
		switch q.Type {
		case "choice":
			if len(q.Choices) > 0 {
				b.WriteString("\n  choices (return the best name):")
				names := make([]string, 0, len(q.Choices))
				for name := range q.Choices {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					b.WriteString("\n    - ")
					b.WriteString(name)
					if desc := strings.TrimSpace(q.Choices[name]); desc != "" {
						b.WriteString(": ")
						b.WriteString(desc)
					}
				}
			}
		case "score":
			if len(q.Levels) > 0 {
				b.WriteString("\n  score levels (0 = first, higher = stronger):")
				for i, level := range q.Levels {
					fmt.Fprintf(&b, "\n    - %d: %s", i, level)
				}
			}
		default: // noul
			if q.Criteria != nil {
				b.WriteString("\n  TRUE when: ")
				b.WriteString(q.Criteria.True)
				b.WriteString("\n  FALSE when: ")
				b.WriteString(q.Criteria.False)
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("\nRespond now with ONLY the JSON object mapping every id to its answer: a number (0..1) for noul, a rubric number for score, and {\"choice\":\"<name>\",\"confidence\":0..1} for choice. One entry per id above.")
	return b.String()
}

// llamacppParseTypedAnswers turns the model's reply into typed answers. It is
// defensive by design: tiny local quants wrap JSON in prose or code fences,
// spell booleans instead of numbers, and mix bare numbers with typed objects.
// Matching the native System One semantics, ids the model didn't answer are
// simply absent from the map (findings without a probability are KEPT
// upstream); a wholly unparsable reply is an error, and callers fail OPEN.
func llamacppParseTypedAnswers(content string, asked map[string]question) (map[string]answer, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, fmt.Errorf("llama-server: empty decision reply")
	}
	content = llamacppStripCodeFence(content)

	candidates := []string{content}
	if embedded := llamacppFirstJSONObject(content); embedded != "" && embedded != content {
		candidates = append(candidates, embedded)
	}

	var answers map[string]answer
	var lastErr error
	for _, cand := range candidates {
		raw, err := llamacppDecodeAnswerObject(cand)
		if err != nil || len(raw) == 0 {
			lastErr = fmt.Errorf("no answer ids in decision reply: %.200s", cand)
			continue
		}
		out := make(map[string]answer, len(raw))
		for id, v := range raw {
			a, aerr := llamacppDecodeOne(v, asked[id].Type)
			if aerr != nil {
				continue // tolerate a partially malformed reply
			}
			out[id] = a
		}
		if len(out) > 0 {
			answers = out
			break
		}
		lastErr = fmt.Errorf("no typed answers in decision reply: %.200s", cand)
	}
	if answers == nil {
		if lastErr == nil {
			lastErr = fmt.Errorf("llama-server: empty decision reply")
		}
		return nil, lastErr
	}
	return answers, nil
}

// llamacppDecodeAnswerObject unmarshals the reply's JSON object, unwrapping
// the {"answers": {...}} shape some quants emit because the native System One
// response looks like it.
func llamacppDecodeAnswerObject(cand string) (map[string]json.RawMessage, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(cand)), &raw); err != nil {
		return nil, err
	}
	if wrapper, ok := raw["answers"]; ok {
		var inner map[string]json.RawMessage
		if err := json.Unmarshal(wrapper, &inner); err == nil && len(inner) > 0 {
			return inner, nil
		}
	}
	return raw, nil
}

// llamacppDecodeOne coerces one raw JSON value into a typed answer, using the
// question type to interpret bare numbers/strings. Objects are parsed as the
// full native answer shape (choice/score/confidence/probabilities/noul).
func llamacppDecodeOne(v json.RawMessage, qType string) (answer, error) {
	var obj struct {
		Type          string             `json:"type"`
		Noul          json.RawMessage    `json:"noul"`
		Choice        string             `json:"choice"`
		Score         *float64           `json:"score"`
		Confidence    *float64           `json:"confidence"`
		Probabilities map[string]float64 `json:"probabilities"`
		Value         *float64           `json:"value"`
	}
	if err := json.Unmarshal(v, &obj); err == nil &&
		(obj.Choice != "" || obj.Score != nil || len(obj.Noul) > 0 || len(obj.Probabilities) > 0 || obj.Value != nil) {
		typ := obj.Type
		if typ == "" {
			typ = qType
		}
		a := answer{Type: typ, Choice: obj.Choice, Confidence: derefOr(obj.Confidence, 0), Probabilities: obj.Probabilities}
		switch typ {
		case "choice":
			if a.Choice == "" && len(a.Probabilities) > 0 {
				a.Choice = argmaxKey(a.Probabilities)
			}
			if a.Choice == "" {
				return answer{}, fmt.Errorf("choice answer missing selection")
			}
		case "score":
			if obj.Score != nil {
				a.Score = *obj.Score
			} else if len(a.Probabilities) > 0 {
				a.Score = expectedLevel(a.Probabilities)
			}
		default: // noul
			p, err := llamacppDecodeNoul(obj.Noul, obj.Value)
			if err != nil {
				return answer{}, err
			}
			a.Noul, a.noulSet = p, true
		}
		return a, nil
	}

	// Bare values: a string is a choice selection (or a spelled probability);
	// a number/bool is a noul probability or a score level.
	var s string
	if err := json.Unmarshal(v, &s); err == nil {
		s = strings.TrimSpace(s)
		if qType == "choice" {
			return answer{Type: "choice", Choice: s}, nil
		}
		if f, ferr := parseFloatLocal(s); ferr == nil {
			return llamacppBareAnswer(f, qType), nil
		}
		switch strings.ToLower(s) {
		case "true":
			return llamacppBareAnswer(1, qType), nil
		case "false":
			return llamacppBareAnswer(0, qType), nil
		}
		return answer{}, fmt.Errorf("answer %q is not a number/boolean", s)
	}
	var num float64
	if err := json.Unmarshal(v, &num); err == nil {
		return llamacppBareAnswer(num, qType), nil
	}
	var b bool
	if err := json.Unmarshal(v, &b); err == nil {
		return llamacppBareAnswer(boolProb(b), qType), nil
	}
	return answer{}, fmt.Errorf("unsupported answer value: %s", string(v))
}

func llamacppBareAnswer(v float64, qType string) answer {
	if qType == "score" {
		return answer{Type: "score", Score: v}
	}
	return answer{Type: "noul", Noul: v, noulSet: true}
}

func llamacppDecodeNoul(raw json.RawMessage, value *float64) (float64, error) {
	if len(raw) > 0 {
		var f float64
		if err := json.Unmarshal(raw, &f); err == nil {
			return f, nil
		}
		var b bool
		if err := json.Unmarshal(raw, &b); err == nil {
			return boolProb(b), nil
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			if f, ferr := parseFloatLocal(strings.TrimSpace(s)); ferr == nil {
				return f, nil
			}
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "true":
				return 1, nil
			case "false":
				return 0, nil
			}
		}
		return 0, fmt.Errorf("unsupported noul answer: %s", string(raw))
	}
	if value != nil {
		return *value, nil
	}
	return 0, fmt.Errorf("noul answer missing probability")
}

// argmaxKey returns the highest-probability key (deterministic alphabetical
// tie-break) — used when a model returns a distribution but no selection.
func argmaxKey(m map[string]float64) string {
	best := ""
	var bestP float64 = -1
	for k, p := range m {
		if p > bestP || (p == bestP && (best == "" || k < best)) {
			best, bestP = k, p
		}
	}
	return best
}

// expectedLevel is the probability-weighted rubric level from a score answer's
// distribution, mirroring the native contract's expected-score semantics.
func expectedLevel(m map[string]float64) float64 {
	var sum, weight float64
	for k, p := range m {
		f, err := parseFloatLocal(strings.TrimSpace(k))
		if err != nil {
			continue
		}
		sum += f * p
		weight += p
	}
	if weight == 0 {
		return 0
	}
	return sum / weight
}

// parseFloatLocal is strconv.ParseFloat by another name — kept local so the
// answer-decoder stays a single dependency-free file.
func parseFloatLocal(s string) (float64, error) {
	return strconv.ParseFloat(s, 64)
}

// llamacppStripCodeFence removes a ```json …``` wrapper the tiniest models
// love to add despite instructions.
func llamacppStripCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	s = strings.TrimPrefix(s, "```")
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[i+1:] // drop the fence's language tag line
	}
	if i := strings.LastIndex(s, "```"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// llamacppFirstJSONObject returns the first balanced JSON object found in s,
// tracking brace depth while ignoring braces inside strings — the same
// last-resort extraction the classifier falls back to when a model rambles.
func llamacppFirstJSONObject(s string) string {
	start := -1
	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case ch == '\\':
				escaped = true
			case ch == '"':
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			depth--
			if depth == 0 && start >= 0 {
				return s[start : i+1]
			}
			if depth < 0 {
				depth = 0
				start = -1
			}
		}
	}
	return ""
}
