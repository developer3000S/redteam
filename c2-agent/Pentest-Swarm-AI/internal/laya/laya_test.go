package laya

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decision"
)

// testRec gives each test an isolated recorder so client tests never append
// to the user's real ~/.pentestswarm/decision-usage.jsonl store.
func testRec(t *testing.T) *decision.Recorder {
	t.Helper()
	return decision.NewRecorder(t.TempDir())
}

// TestTruePositiveProbabilitiesAgainstContract replays the exact /v1/systemone
// request shape the offline decision model (Laya) documents: state + questions
// with type "noul" and true/false criteria, answered by a noul probability.
func TestTruePositiveProbabilitiesAgainstContract(t *testing.T) {
	var gotReq sysOneRequest
	var gotAuth, gotContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("bad request body: %v", err)
		}
		ans := map[string]answer{}
		for id := range gotReq.Questions {
			// echo a deterministic score: "real" ids high, "fp" ids low
			p := 0.9
			if id == "fp" {
				p = 0.1
			}
			ans[id] = answer{Type: "noul", Noul: p}
		}
		_ = json.NewEncoder(w).Encode(sysOneResponse{Model: gotReq.Model, Answers: ans})
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	probs, err := c.TruePositiveProbabilities(context.Background(), "Target: crapi",
		map[string]string{"real": "JWT alg:none takeover", "fp": "missing security header"})
	if err != nil {
		t.Fatal(err)
	}
	if probs["real"] != 0.9 || probs["fp"] != 0.1 {
		t.Fatalf("unexpected probs: %v", probs)
	}
	// Offline contract: no Authorization header, JSON request payload.
	if gotAuth != "" {
		t.Fatalf("offline model must not send an auth header, got %q", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Fatalf("content-type = %q", gotContentType)
	}
	if gotReq.Model != DefaultModel {
		t.Fatalf("expected default model %q, got %q", DefaultModel, gotReq.Model)
	}
	for _, q := range gotReq.Questions {
		if q.Type != "noul" {
			t.Fatalf("question type = %q, want noul", q.Type)
		}
		if q.Criteria == nil || q.Criteria.True == "" || q.Criteria.False == "" {
			t.Fatalf("expected explicit true/false criteria, got %+v", q)
		}
	}
}

func TestScoreStrategies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sysOneRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		ans := map[string]answer{}
		for id := range req.Questions {
			// "strong" strategy scores high, "weak" low.
			p := 0.2
			if id == "strong" {
				p = 0.95
			}
			ans[id] = answer{Type: "noul", Noul: p}
		}
		_ = json.NewEncoder(w).Encode(sysOneResponse{Model: req.Model, Answers: ans})
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	scores, err := c.ScoreStrategies(context.Background(), "Target: crapi; BOLA on /orders confirmed",
		map[string]string{
			"strong": "Chain: harvest order IDs → replay with victim JWT → confirm BOLA account takeover",
			"weak":   "Retry a missing-security-header check",
		})
	if err != nil {
		t.Fatal(err)
	}
	if scores["strong"] <= scores["weak"] {
		t.Fatalf("expected strong > weak, got %v", scores)
	}
	if scores["strong"] != 0.95 {
		t.Fatalf("strong score = %v", scores["strong"])
	}
}

// The offline model may answer with a bare number instead of the typed shape;
// both must decode.
func TestTolerantAnswerShapes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"laya","answers":{"typed":{"type":"noul","noul":0.42},"bare":0.13}}`))
		_ = r
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	probs, err := c.TruePositiveProbabilities(context.Background(), "s", map[string]string{
		"typed": "a", "bare": "b",
	})
	if err != nil {
		t.Fatal(err)
	}
	if probs["typed"] != 0.42 || probs["bare"] != 0.13 {
		t.Fatalf("unexpected probs: %v", probs)
	}
}

// WithModel / WithEndpoint must override package defaults; empty values keep
// the defaults so callers can pass flags through untouched.
func TestOptionsAndDefaults(t *testing.T) {
	t.Setenv(EnvModel, "qwen2.5-decision")
	gotModel := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sysOneRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotModel = req.Model
		_ = json.NewEncoder(w).Encode(sysOneResponse{Model: req.Model, Answers: map[string]answer{"ping": {Type: "noul", Noul: 0.5}}})
	}))
	defer srv.Close()

	// Empty WithModel → env override wins.
	c := New(WithEndpoint(srv.URL), WithModel(""), WithRecorder(testRec(t)))
	if err := c.HealthCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotModel != "qwen2.5-decision" {
		t.Fatalf("env model not honored: %q", gotModel)
	}

	// Explicit WithModel wins over env.
	c = New(WithEndpoint(srv.URL), WithModel("laya"), WithRecorder(testRec(t)))
	if err := c.HealthCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotModel != "laya" {
		t.Fatalf("explicit model not honored: %q", gotModel)
	}

	// Defaults when nothing set anywhere.
	t.Setenv(EnvModel, "")
	c = New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	if c.ModelName() != DefaultModel {
		t.Fatalf("ModelName = %q, want %q", c.ModelName(), DefaultModel)
	}
}

// An unpulled model (server fully down) surfaces as a transport error so
// preflight can fail fast with an actionable message.
func TestHealthCheckServerDown(t *testing.T) {
	c := New(WithEndpoint("http://localhost:1/v1/systemone"), WithRecorder(testRec(t)))
	if err := c.HealthCheck(context.Background()); err == nil {
		t.Fatal("expected an error when the local model server is not running")
	}
}

func TestHealthCheckServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	if err := c.HealthCheck(context.Background()); err == nil {
		t.Fatal("expected 500 error")
	}
}

// More items than the batch cap are chunked across calls; transport failure in
// a later chunk propagates so callers fail open.
func TestBatchingAcrossRequests(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req sysOneRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		ans := map[string]answer{}
		for id := range req.Questions {
			ans[id] = answer{Type: "noul", Noul: 0.5}
		}
		_ = json.NewEncoder(w).Encode(sysOneResponse{Model: req.Model, Answers: ans})
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	items := make(map[string]string)
	for i := 0; i < 20; i++ {
		items[fmt.Sprintf("id%d", i)] = "text"
	}
	if _, err := c.TruePositiveProbabilities(context.Background(), "s", items); err != nil {
		t.Fatal(err)
	}
	if calls != 2 { // ceil(20/16)
		t.Fatalf("expected 2 batched calls, got %d", calls)
	}
}

// Empty input is a no-op that never hits the network.
func TestEmptyInputNoRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("expected no call for empty input")
	}))
	defer srv.Close()
	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	if _, err := c.TruePositiveProbabilities(context.Background(), "s", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ScoreStrategies(context.Background(), "s", nil); err != nil {
		t.Fatal(err)
	}
}

// --- llama.cpp backend (llama-server translation) ---

// newLlamaServer is a fake llama-server WITHOUT decision support: no
// /v1/systemone route (404, the way old builds answer), while POST
// /v1/chat/completions echoes a canned reply and other paths 404 loudly.
func newLlamaServer(t *testing.T, reply func(chatReq llamacppChatRequest) string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/systemone":
			// Old-build / text-model fake: the decision route is absent.
			w.WriteHeader(http.StatusNotFound)
			return
		case "/v1/chat/completions":
			var chatReq llamacppChatRequest
			if err := json.NewDecoder(r.Body).Decode(&chatReq); err != nil {
				t.Errorf("bad chat request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if chatReq.Stream {
				t.Error("decision decisions must not stream")
			}
			if chatReq.Temperature != 0 {
				t.Errorf("temperature = %v, want 0 (deterministic scoring)", chatReq.Temperature)
			}
			if len(chatReq.Messages) != 2 || chatReq.Messages[0].Role != "system" || chatReq.Messages[1].Role != "user" {
				t.Fatalf("messages = %+v, want system+user", chatReq.Messages)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-laya", "model": chatReq.Model,
				"choices": []map[string]any{{
					"index":   0,
					"message": map[string]any{"role": "assistant", "content": reply(chatReq)},
				}},
				"usage": map[string]any{"prompt_tokens": 410, "completion_tokens": 26, "total_tokens": 436},
			})
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv
}

func cannedJSON(s string) func(llamacppChatRequest) string {
	return func(llamacppChatRequest) string { return s }
}

// The happy path: the llama.cpp backend translates the System One pass into
// one chat completion and parses the JSON object back into probabilities —
// so laya.gguf served by llama-server can filter findings without Ollama.
func TestLlamaCppBackendTranslatesNoul(t *testing.T) {
	srv := newLlamaServer(t, cannedJSON(`{"real": 0.87, "fp": 0.05}`))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	probs, err := c.TruePositiveProbabilities(context.Background(), "Target: crapi",
		map[string]string{"real": "JWT alg:none takeover", "fp": "missing security header"})
	if err != nil {
		t.Fatalf("TruePositiveProbabilities: %v", err)
	}
	if probs["real"] != 0.87 || probs["fp"] != 0.05 {
		t.Fatalf("unexpected probs: %v", probs)
	}
	if c.Backend() != BackendLlamaCpp {
		t.Fatalf("Backend() = %q, want llamacpp", c.Backend())
	}
	if c.endpoint != llamacppNormalizeEndpoint(srv.URL) {
		t.Fatalf("endpoint = %q, want %q", c.endpoint, llamacppNormalizeEndpoint(srv.URL))
	}
}

// The user message must carry state + every question's instruction and the
// TRUE/FALSE criteria — the model scores nothing without the criteria.
func TestLlamaCppBackendPromptCarriesCriteria(t *testing.T) {
	var gotUserPrompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/systemone" {
			// Old-build fake: no native decision route → translation path.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var chatReq llamacppChatRequest
		if err := json.NewDecoder(r.Body).Decode(&chatReq); err != nil {
			t.Errorf("bad chat request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotUserPrompt = chatReq.Messages[1].Content
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-laya",
			"choices": []map[string]any{{
				"index": 0, "message": map[string]any{"role": "assistant", "content": `{"f0": 0.9}`},
			}},
		})
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithModel("laya.gguf"), WithRecorder(testRec(t)))
	if _, err := c.TruePositiveProbabilities(context.Background(), "Target state here",
		map[string]string{"f0": "JWT alg:none takeover"}); err != nil {
		t.Fatalf("complete: %v", err)
	}
	for _, want := range []string{"Target state here", "[noul] f0", "JWT alg:none takeover", "TRUE when", "FALSE when"} {
		if !strings.Contains(gotUserPrompt, want) {
			t.Fatalf("user prompt missing %q:\n%s", want, gotUserPrompt)
		}
	}
}

// Prose-wrapped replies (the tiny-quant reality) still parse: the decoder
// finds the first balanced JSON object inside the text.
func TestLlamaCppBackendParsesProseWrap(t *testing.T) {
	srv := newLlamaServer(t, cannedJSON("Sure! Here is the scoring:\n```json\n{\"real\": 0.91, \"fp\": 0}\n```\nDone."))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	probs, err := c.TruePositiveProbabilities(context.Background(), "s",
		map[string]string{"real": "sql", "fp": "header"})
	if err != nil {
		t.Fatalf("parse prose-wrapped reply: %v", err)
	}
	if probs["real"] != 0.91 || probs["fp"] != 0 {
		t.Fatalf("unexpected probs: %v", probs)
	}
}

// Booleans and the {"answers": …} wrapper shape are tolerated — matching the
// native contract's typed answers, spelled the way small models spell them.
func TestLlamaCppBackendToleratesWrappedShape(t *testing.T) {
	srv := newLlamaServer(t, cannedJSON(`{"answers": {"real": true, "fp": "0.08"}}`))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	probs, err := c.TruePositiveProbabilities(context.Background(), "s",
		map[string]string{"real": "sql", "fp": "header"})
	if err != nil {
		t.Fatalf("parse wrapped reply: %v", err)
	}
	if probs["real"] != 1 || probs["fp"] != 0.08 {
		t.Fatalf("unexpected probs: %v", probs)
	}
}

// An unparsable reply is an error the callers fail OPEN on (findings kept) —
// never a silent zero.
func TestLlamaCppBackendFailsOpenOnGarbage(t *testing.T) {
	srv := newLlamaServer(t, cannedJSON("I could not decide, sorry."))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	probs, err := c.TruePositiveProbabilities(context.Background(), "s",
		map[string]string{"real": "sql"})
	if err == nil {
		t.Fatal("expected an error for a prose-only reply")
	}
	if len(probs) != 0 {
		t.Fatalf("expected no probabilities on failure, got %v", probs)
	}
}

// Smaller batches: 20 questions must split into 3 llama.cpp calls (8/call),
// the tiny-quant-friendly batch size — not the native 2 calls of 16.
func TestLlamaCppBackendBatchSize(t *testing.T) {
	calls := 0
	srv := newLlamaServer(t, func(chatReq llamacppChatRequest) string {
		calls++
		// Echo every id the user prompt asked about so each batch parses.
		asked := extractNoulIDs(chatReq.Messages[1].Content)
		m := make(map[string]float64, len(asked))
		for _, id := range asked {
			m[id] = 0.5
		}
		b, _ := json.Marshal(m)
		return string(b)
	})
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	items := make(map[string]string)
	for i := 0; i < 20; i++ {
		items[fmt.Sprintf("id%d", i)] = "x"
	}
	if _, err := c.TruePositiveProbabilities(context.Background(), "s", items); err != nil {
		t.Fatalf("scoring: %v", err)
	}
	if calls != 3 { // ceil(20/8)
		t.Fatalf("expected 3 batched llama.cpp calls, got %d", calls)
	}
}

// extractNoulIDs pulls the "- [noul] <id>:" ids out of a rendered user
// prompt — the fake llama-server uses it to echo complete answers.
func extractNoulIDs(userPrompt string) []string {
	var ids []string
	for _, line := range strings.Split(userPrompt, "\n") {
		const prefix = "- [noul] "
		const suffix = ":"
		if strings.HasPrefix(line, prefix) && strings.HasSuffix(line, suffix) {
			ids = append(ids, strings.TrimSuffix(strings.TrimPrefix(line, prefix), suffix))
		}
	}
	return ids
}

// The backend default comes from LAYA_BACKEND without options.
func TestLlamaCppBackendFromEnv(t *testing.T) {
	t.Setenv(EnvBackend, "llama.cpp") // alias spelling must work too
	c := New(WithRecorder(testRec(t)))
	if c.backend != BackendLlamaCpp {
		t.Fatalf("backend = %q, want llamacpp via %s", c.backend, EnvBackend)
	}
	if c.endpoint != DefaultLlamaCppEndpoint {
		t.Fatalf("endpoint = %q, want %q (llama-server default port)", c.endpoint, DefaultLlamaCppEndpoint)
	}
	// An Ollama-style full-systemone URL from LAYA_ENDPOINT must be base-fied.
	t.Setenv(EnvEndpoint, "http://localhost:1337/v1/systemone")
	c2 := New(WithRecorder(testRec(t)))
	if c2.endpoint != "http://localhost:1337" {
		t.Fatalf("endpoint = %q, want the base-fied llama-server URL", c2.endpoint)
	}

	// Explicit ollama wins over env llamacpp. LAYA_ENDPOINT is neutralized
	// (set empty) so the resolved default is the thing under test.
	t.Setenv(EnvEndpoint, "")
	c3 := New(WithBackend(BackendOllama), WithRecorder(testRec(t)))
	if c3.backend != BackendOllama || c3.endpoint != DefaultEndpoint {
		t.Fatalf("explicit ollama backend lost: %q %q", c3.backend, c3.endpoint)
	}
}

// HealthCheck on the llamacpp backend exercises what the server actually
// serves: a decision-model build answers the native /v1/systemone route
// directly; an old build (this fake llama-server, no decision route) falls
// through to the chat translation. Either way the ping question must be
// asked and answered scoreably — that's what preflight needs.
func TestLlamaCppBackendHealthCheck(t *testing.T) {
	srv := newLlamaServer(t, cannedJSON(`{"ping": 1}`))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	if err := c.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck: %v", err)
	}

	// A reply without the ping id means the model isn't scoring — still
	// "reachable," but the health of the DECISION answer is what matters.
	srv2 := newLlamaServer(t, cannedJSON(`{}`))
	defer srv2.Close()
	c2 := New(WithEndpoint(srv2.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	if err := c2.HealthCheck(context.Background()); err == nil {
		t.Fatal("expected health check to fail when the model answers nothing scoreable")
	}
}

// --- llama.cpp backend: native /v1/systemone (decision-model build) ---

// TestLlamaCppBackendUsesNativeRoute covers the modern llama.cpp built for
// decision models ("This model is a decision model without text generation,
// use /v1/systemone"): the native contract is spoken directly — the chat
// route is never touched — batches stay 8-per-call, and the detected route
// is cached so later batches hit the native route straight away.
func TestLlamaCppBackendUsesNativeRoute(t *testing.T) {
	var systemoneCalls, chatCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/systemone":
			systemoneCalls++
			var req sysOneRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("bad systemone request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			ans := map[string]answer{}
			for id := range req.Questions {
				ans[id] = answer{Type: "noul", Noul: 0.77}
			}
			_ = json.NewEncoder(w).Encode(sysOneResponse{
				Model:   req.Model,
				Answers: ans,
				Usage:   &sysOneUsage{InputTokens: 40, OutputTokens: 3},
			})
		case "/v1/chat/completions":
			chatCalls++
			// What a decision-model llama-server answers on this route:
			// text generation is simply not available.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"This model is a decision model without text generation, use /v1/systemone"}}`))
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	items := make(map[string]string)
	for i := 0; i < 9; i++ { // 9 items → 2 native batches of 8 (llamacpp batch cap)
		items[fmt.Sprintf("id%d", i)] = "JWT alg:none takeover"
	}
	probs, err := c.TruePositiveProbabilities(context.Background(), "Target: crapi", items)
	if err != nil {
		t.Fatalf("native scoring: %v", err)
	}
	if probs["id0"] != 0.77 {
		t.Fatalf("probability = %v, want 0.77", probs["id0"])
	}
	if chatCalls != 0 {
		t.Fatalf("chat route hit %d times, want 0 — a decision model must not be asked for text", chatCalls)
	}
	if systemoneCalls != 2 { // ceil(9/8)
		t.Fatalf("native batches = %d, want 2", systemoneCalls)
	}

	// Route cached: a second call must not re-probe (only its own batches).
	if _, err := c.ScoreStrategies(context.Background(), "s", map[string]string{"strong": "chain two findings"}); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if systemoneCalls != 3 {
		t.Fatalf("native batches after second call = %d, want 3 (route must be cached)", systemoneCalls)
	}
}

// A decision-capable route that fails anyway (500) must surface AS AN ERROR —
// not silently degrade into the chat fallback, which a decision model would
// reject with "use /v1/systemone". The route also stays unprobed so a
// transient failure doesn't hard-code a wrong capability.
func TestLlamaCppBackendNativeErrorNotMasked(t *testing.T) {
	var nativeCalls, chatCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/systemone":
			nativeCalls++
			w.WriteHeader(http.StatusInternalServerError)
		case "/v1/chat/completions":
			chatCalls++
			w.WriteHeader(http.StatusBadRequest)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	_, err := c.TruePositiveProbabilities(context.Background(), "s", map[string]string{"real": "sql"})
	if err == nil {
		t.Fatal("expected the 500 to surface as an error")
	}
	if !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("error = %v, want the underlying route failure", err)
	}
	if chatCalls != 0 {
		t.Fatalf("chat route hit %d times — a 500 on the native route must not fall back", chatCalls)
	}
	// Unresolved capability: the next call probes the native route again.
	if _, err := c.ScoreStrategies(context.Background(), "s", map[string]string{"one": "s"}); err == nil {
		t.Fatal("expected the retry to fail the same way")
	}
	if nativeCalls != 2 {
		t.Fatalf("native route hit %d times, want 2 (no caching of a failed probe)", nativeCalls)
	}
}

// The chat fallback must kick in only after the native route misses (404) and
// be CACHED from then on — the probe happens once for the whole process, then
// every batch goes straight to the translation path the old build actually
// has.
func TestLlamaCppBackendFallbackProbeOnce(t *testing.T) {
	native, chat := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/systemone":
			native++
			w.WriteHeader(http.StatusNotFound) // old build: no decision route
		case "/v1/chat/completions":
			chat++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-laya",
				"choices": []map[string]any{{
					"index":   0,
					"message": map[string]any{"role": "assistant", "content": `{"real": 0.91, "fp": 0.1}`},
				}},
			})
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	probs, err := c.TruePositiveProbabilities(context.Background(), "s", map[string]string{"real": "sql", "fp": "hdr"})
	if err != nil {
		t.Fatalf("scoring via fallback: %v", err)
	}
	if probs["real"] != 0.91 || probs["fp"] != 0.1 {
		t.Fatalf("unexpected probs: %v", probs)
	}
	if native != 1 {
		t.Fatalf("native probe count = %d, want 1 (the miss caches the capability)", native)
	}
	if chat != 1 {
		t.Fatalf("chat batches = %d, want 1", chat)
	}
	// Cached: a second call skips the probe entirely.
	if _, err := c.TruePositiveProbabilities(context.Background(), "s", map[string]string{"real2": "xss"}); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if native != 1 {
		t.Fatalf("native probe count after second call = %d, want still 1", native)
	}
	if chat != 2 {
		t.Fatalf("chat batches after second call = %d, want 2", chat)
	}
}

// The endpoint alias handling: /v1 and /v1/systemone suffixes are trimmed so
// operators can paste either form (and an Ollama-style default keeps working
// after flipping the backend).
func TestLlamaCppEndpointAliasForms(t *testing.T) {
	cases := map[string]string{
		"http://localhost:8080":              "http://localhost:8080",
		"http://localhost:8080/":             "http://localhost:8080",
		"http://localhost:8080/v1":           "http://localhost:8080",
		"http://localhost:8080/v1/systemone": "http://localhost:8080",
		"http://192.0.2.9:8081":              "http://192.0.2.9:8081",
	}
	for in, want := range cases {
		if got := llamacppNormalizeEndpoint(in); got != want {
			t.Errorf("llamacppNormalizeEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- full-trace audit trail (what went in / what was decided) ---

// A native Ollama-contract call lands in the audit trail with the FULL trace:
// the state text, every question's instruction + criteria, and the exact
// probability the model answered per id.
func TestAuditTrailCapturesNativeQandA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sysOneRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		ans := map[string]answer{}
		for id := range req.Questions {
			ans[id] = answer{Type: "noul", Noul: 0.31}
		}
		_ = json.NewEncoder(w).Encode(sysOneResponse{Model: req.Model, Answers: ans})
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	if _, err := c.TruePositiveProbabilities(context.Background(), "Target: crapi",
		map[string]string{"fp": "missing security header"}); err != nil {
		t.Fatal(err)
	}

	trail := c.rec.AuditTrail(10, 0)
	if len(trail) != 1 {
		t.Fatalf("audit records = %d, want 1", len(trail))
	}
	a := trail[0]
	if a.Provider != "laya" || a.Model != DefaultModel || a.Backend != BackendOllama || a.OK != true {
		t.Fatalf("audit header wrong: %+v", a)
	}
	if a.Endpoint != srv.URL || a.Route != "native" {
		t.Fatalf("audit endpoint/route = %q/%q, want %q/native", a.Endpoint, a.Route, srv.URL)
	}
	if a.State != "Target: crapi" {
		t.Fatalf("state not captured verbatim: %q", a.State)
	}
	if len(a.Questions) != 1 || a.Questions[0].ID != "fp" {
		t.Fatalf("questions not captured: %+v", a.Questions)
	}
	q := a.Questions[0]
	if q.Instructions == "" || q.Criteria == nil || q.Criteria.True == "" || q.Criteria.False == "" {
		t.Fatalf("instructions/criteria not captured: %+v", q)
	}
	if q.Noul == nil || *q.Noul != 0.31 {
		t.Fatalf("answered probability not captured: %+v", q)
	}
}

// The llama.cpp native route audits with Route=native, Backend=llamacpp, and
// real token counts; the chat fallback audits with Route=chat and the RAW
// model reply — the trace tells the two apart.
func TestAuditTrailDistinguishesRoutes(t *testing.T) {
	// Native decision-model llama-server.
	native := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req sysOneRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		ans := map[string]answer{}
		for id := range req.Questions {
			ans[id] = answer{Type: "noul", Noul: 0.5}
		}
		_ = json.NewEncoder(w).Encode(sysOneResponse{
			Model:   req.Model,
			Answers: ans,
			Usage:   &sysOneUsage{InputTokens: 33, OutputTokens: 4},
		})
	}))
	defer native.Close()

	c := New(WithEndpoint(native.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	if _, err := c.TruePositiveProbabilities(context.Background(), "s", map[string]string{"x": "sql"}); err != nil {
		t.Fatal(err)
	}
	a := c.rec.AuditTrail(1, 0)[0]
	if a.Route != "native" || a.Backend != BackendLlamaCpp || !strings.HasSuffix(a.Endpoint, "/v1/systemone") {
		t.Fatalf("native audit = %q/%q on %q", a.Route, a.Backend, a.Endpoint)
	}
	if a.InputTokens != 33 || a.OutputTokens != 4 || a.Questions[0].Noul == nil || *a.Questions[0].Noul != 0.5 {
		t.Fatalf("native trace lost numbers: %+v", a)
	}

	// Old-build llama-server: the chat translation — the record carries the
	// model's raw reply text.
	chat := newLlamaServer(t, cannedJSON(`{"x": 0.62}`))
	defer chat.Close()
	c2 := New(WithEndpoint(chat.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	if _, err := c2.TruePositiveProbabilities(context.Background(), "s", map[string]string{"x": "sql"}); err != nil {
		t.Fatal(err)
	}
	ca := c2.rec.AuditTrail(1, 0)[0]
	if ca.Route != "chat" || ca.Backend != BackendLlamaCpp {
		t.Fatalf("chat audit = %q/%q, want chat/llamacpp", ca.Route, ca.Backend)
	}
	if !strings.Contains(ca.Raw, `"x": 0.62`) || ca.Questions[0].Noul == nil || *ca.Questions[0].Noul != 0.62 {
		t.Fatalf("chat trace missing raw reply/probability: raw=%q q=%+v", ca.Raw, ca.Questions)
	}
}

// Failed calls are audited too: the error, what the server replied (here a
// "use /v1/systemone"-style body), and zero/absent decisions.
func TestAuditTrailRecordsFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"bad question shape"}}`))
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithBackend(BackendLlamaCpp), WithRecorder(testRec(t)))
	if _, err := c.TruePositiveProbabilities(context.Background(), "s", map[string]string{"x": "sql"}); err == nil {
		t.Fatal("expected the 400 to surface")
	}
	a := c.rec.AuditTrail(1, 0)[0]
	if a.OK || a.Error == "" || !strings.Contains(a.Error, "status 400") {
		t.Fatalf("failure not audited: ok=%v err=%q", a.OK, a.Error)
	}
	if !strings.Contains(a.Raw, "bad question shape") {
		t.Fatalf("server's error body not captured as the raw reply: %q", a.Raw)
	}
	if a.Questions[0].Noul != nil {
		t.Fatalf("a failed call answered nothing: %+v", a.Questions)
	}
}

// TestScoreModels replays the model-routing question shape: state (which
// carries the role's task — folded in once, shared by every candidate) plus
// one noul question per candidate model, whose instructions carry the
// candidate's facts and whose criteria spell out true/false. The task must
// ride in the state, not the instructions: repeating it per question
// overflowed the native server's per-question budget (a 400 for the batch).
func TestScoreModels(t *testing.T) {
	var gotReq sysOneRequest
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("bad request body: %v", err)
		}
		ans := map[string]answer{}
		for id := range gotReq.Questions {
			// the small model is the better fit for the (bulk) task
			p := 0.3
			if id == "qwen2.5:7b" {
				p = 0.9
			}
			ans[id] = answer{Type: "noul", Noul: p}
		}
		_ = json.NewEncoder(w).Encode(sysOneResponse{Model: gotReq.Model, Answers: ans})
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	task := "Reconnaissance: parse large tool outputs and extract the attack surface as JSON."
	scores, err := c.ScoreModels(context.Background(), "Target: crapi; 3 local models installed",
		task, map[string]string{
			"qwen2.5:7b": "qwen2.5:7b; 7B parameters; qwen2.5 family; Q4_K_M quantization; supports native tool calling",
			"qwen3:32b":  "qwen3:32b; 33B parameters; qwen3 family; Q4_K_M quantization; supports native tool calling",
		})
	if err != nil {
		t.Fatal(err)
	}
	if scores["qwen2.5:7b"] != 0.9 || scores["qwen3:32b"] != 0.3 {
		t.Fatalf("unexpected scores: %v", scores)
	}
	if calls != 1 {
		t.Errorf("expected one batched call for 2 candidates, got %d", calls)
	}
	if gotReq.State == "" || !strings.Contains(gotReq.State, "crapi") {
		t.Errorf("state not carried: %q", gotReq.State)
	}
	if !strings.Contains(gotReq.State, task) {
		t.Errorf("state must carry the task text once (shared by every candidate), got: %q", gotReq.State)
	}
	if len(gotReq.Questions) != 2 {
		t.Fatalf("expected one question per candidate, got %d", len(gotReq.Questions))
	}
	for id, q := range gotReq.Questions {
		if q.Type != "noul" {
			t.Fatalf("question %s type = %q, want noul", id, q.Type)
		}
		if strings.Contains(q.Instructions, task) {
			t.Errorf("question %s must not repeat the task (budget overflow), got: %q", id, q.Instructions)
		}
		if !strings.Contains(q.Instructions, id) {
			t.Errorf("question %s must embed the candidate's facts (its id at minimum), got: %q", id, q.Instructions)
		}
		if q.Criteria == nil || q.Criteria.True == "" || q.Criteria.False == "" {
			t.Fatalf("question %s needs explicit true/false criteria, got %+v", id, q)
		}
	}
}

// ScoreModels fails open by contract: a transport error surfaces to the
// caller (which falls back to a heuristic), and never returns partial
// garbage.
func TestScoreModels_ServerDown(t *testing.T) {
	c := New(WithEndpoint("http://127.0.0.1:1"), WithRecorder(testRec(t)))
	_, err := c.ScoreModels(context.Background(), "s", "task", map[string]string{"m": "facts"})
	if err == nil {
		t.Fatal("expected a transport error for a dead server")
	}
}

// TestFitQuestion trims over-budget questions into the native server's
// per-question budgets: each criteria option within its own cap, the
// instructions within the remaining budget, and the head (the load-bearing
// content) always preserved. Under-budget questions pass through verbatim.
func TestFitQuestion(t *testing.T) {
	short := fitQuestion(question{
		Type:         "noul",
		Instructions: "Candidate model: tiny; 1B parameters",
		Criteria:     &criteria{True: "capable enough", False: "too weak"},
	})
	if short.Instructions != "Candidate model: tiny; 1B parameters" {
		t.Errorf("under-budget instructions must pass verbatim, got %q", short.Instructions)
	}
	if short.Criteria.True != "capable enough" || short.Criteria.False != "too weak" {
		t.Errorf("under-budget criteria must pass verbatim, got %+v", short.Criteria)
	}

	long := fitQuestion(question{
		Type:         "noul",
		Instructions: "Title: SQL injection\nDescription: " + strings.Repeat("parameter evidence detail ", 100),
		Criteria: &criteria{
			True:  strings.Repeat("criterion ", 30),
			False: "not a real vulnerability",
		},
	})
	if got := estimateTokens(long.Criteria.True); got > criteriaOptionTokenLimit {
		t.Errorf("true criterion over the option cap: %d tokens (limit %d)", got, criteriaOptionTokenLimit)
	}
	budget := questionTokenBudget - estimateTokens(long.Criteria.True) - estimateTokens(long.Criteria.False)
	if got := estimateTokens(long.Instructions); got > budget {
		t.Errorf("instructions over budget: %d tokens (limit %d)", got, budget)
	}
	if !strings.Contains(long.Instructions, "Title: SQL injection") {
		t.Errorf("the head must survive trimming, got %q", long.Instructions)
	}
	if !strings.Contains(long.Instructions, "…") {
		t.Errorf("a trimmed instructions text must be marked, got %q", long.Instructions)
	}
}

// TestNativeBudgetFit replays the real server's behavior: the mock rejects
// any over-budget question with the same 400 the local System One server
// returns, and the client must fit every question so long findings score
// instead of failing the whole pass.
func TestNativeBudgetFit(t *testing.T) {
	var gotReq sysOneRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("bad request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for id, q := range gotReq.Questions {
			// Mirror the server's limits with the same estimate the fitter
			// uses; fitSafety means a fitted question lands well under.
			limit := instructionsWithoutCriteriaLimit
			if q.Criteria != nil {
				for _, opt := range []string{q.Criteria.True, q.Criteria.False} {
					if estimateTokens(opt) > criteriaOptionTokenLimit {
						t.Errorf("question %s: criteria option over the cap: %q", id, opt)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
				}
				limit = questionTokenBudget - estimateTokens(q.Criteria.True) - estimateTokens(q.Criteria.False)
			}
			if estimateTokens(q.Instructions) > limit {
				t.Errorf("question %s: %d instruction tokens over limit %d: %q",
					id, estimateTokens(q.Instructions), limit, q.Instructions)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		ans := map[string]answer{}
		for id := range gotReq.Questions {
			ans[id] = answer{Type: "noul", Noul: 0.7}
		}
		_ = json.NewEncoder(w).Encode(sysOneResponse{Model: gotReq.Model, Answers: ans})
	}))
	defer srv.Close()

	c := New(WithEndpoint(srv.URL), WithRecorder(testRec(t)))
	long := "Title: SQL injection in /api/orders\nSeverity: critical\nDescription: " +
		strings.Repeat("unescaped parameter reaches the query ", 100)
	probs, err := c.TruePositiveProbabilities(context.Background(), "Target: crapi",
		map[string]string{"f0": long, "f1": "missing security header"})
	if err != nil {
		t.Fatalf("long finding must be fitted, not rejected: %v", err)
	}
	if probs["f0"] != 0.7 || probs["f1"] != 0.7 {
		t.Fatalf("unexpected probs: %v", probs)
	}
	if !strings.Contains(gotReq.Questions["f0"].Instructions, "Title: SQL injection") {
		t.Errorf("trimmed finding lost its head: %q", gotReq.Questions["f0"].Instructions)
	}
}
