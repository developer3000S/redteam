package engine

// Budget enforcement regression tests. CampaignConfig.MaxCostUSD is a hard
// per-run spend cap on BOTH paths: the swarm winds down via its 3s meter
// ticker (swarm_runner.go), the sequential runner checks the meter at phase
// boundaries (runner.go). These tests drive the real provider factory
// (prompts.NewProviderWithRetry) against a fake OpenAI-compatible endpoint
// and count the LLM calls each path actually makes.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/config"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

const (
	budgetTestModel = "gpt-4o" // priced in internal/llm/pricing.go: $2.50/M in, $10/M out
	budgetCapUSD    = 0.01     // exceeded by the very first call (each call costs $0.52)
)

// budgetTestServer is a fake OpenAI chat-completions endpoint. Every
// completion returns usage worth $0.52 (200k input + 2k output tokens at
// gpt-4o rates) and counts hits by pipeline stage, keyed on prompt markers
// from the real agents' prompts.
type budgetTestServer struct {
	srv    *httptest.Server
	hits   atomic.Int64
	mu     sync.Mutex
	stages map[string]int
}

func newBudgetTestServer(t *testing.T) *budgetTestServer {
	t.Helper()
	bs := &budgetTestServer{stages: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := bs.hits.Add(1)
		tag := "other"
		switch {
		case strings.Contains(string(body), "AttackSurface schema"):
			tag = "recon-analyze"
		case strings.Contains(string(body), "security vulnerability classifier"):
			tag = "classify-batch"
		case strings.Contains(string(body), "remediation"):
			tag = "report-remediation"
		case strings.Contains(string(body), "executive summary"):
			tag = "report-exec-summary"
		}
		bs.mu.Lock()
		bs.stages[tag]++
		bs.mu.Unlock()

		content := `{"summary":"ok"}`
		if tag == "recon-analyze" {
			content = budgetTestSurfaceJSON()
		}
		resp := map[string]any{
			"id":     fmt.Sprintf("chatcmpl-%d", n),
			"model":  budgetTestModel,
			"object": "chat.completion",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{
				"prompt_tokens":     200000, // $0.50 per call
				"completion_tokens": 2000,   // $0.02 per call
				"total_tokens":      202000,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	bs.srv = httptest.NewServer(mux)
	t.Cleanup(bs.srv.Close)
	return bs
}

func (bs *budgetTestServer) stage(tag string) int {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	return bs.stages[tag]
}

func (bs *budgetTestServer) total() int64 { return bs.hits.Load() }

// budgetTestSurfaceJSON returns a valid AttackSurface carrying 45 open-port
// hosts, so extractRawFindings manufactures that many findings downstream of
// the recon phase (45 findings → 3 classify batches + 45 remediation calls in
// an uncapped run).
func budgetTestSurfaceJSON() string {
	type host struct {
		IP        string `json:"ip"`
		OpenPorts []int  `json:"open_ports"`
	}
	hosts := make([]host, 45)
	for i := range hosts {
		hosts[i] = host{IP: fmt.Sprintf("10.0.%d.%d", i/256, i%256), OpenPorts: []int{80}}
	}
	b, _ := json.Marshal(map[string]any{
		"target":       "example.invalid",
		"subdomains":   []string{},
		"hosts":        hosts,
		"endpoints":    []string{},
		"technologies": map[string]string{},
	})
	return string(b)
}

type budgetEventCollector struct {
	mu     sync.Mutex
	events []pipeline.CampaignEvent
}

func (ec *budgetEventCollector) onEvent(e pipeline.CampaignEvent) {
	ec.mu.Lock()
	ec.events = append(ec.events, e)
	ec.mu.Unlock()
}

func (ec *budgetEventCollector) detailsContaining(substr string) []string {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	var out []string
	for _, e := range ec.events {
		if strings.Contains(e.Detail, substr) {
			out = append(out, e.Detail)
		}
	}
	return out
}

func newBudgetTestRunner(t *testing.T, bs *budgetTestServer) *Runner {
	t.Helper()
	return NewRunner(&config.Config{
		Orchestrator: config.OrchestratorConfig{
			Provider: "openai",
			APIKey:   "budget-test-key",
			Model:    budgetTestModel,
			Endpoint: bs.srv.URL,
		},
	})
}

func budgetTestCampaignConfig() CampaignConfig {
	return CampaignConfig{
		Target:     "example.invalid",
		Scope:      []string{"example.invalid"},
		Objective:  "budget enforcement regression",
		Mode:       "standard",
		DryRun:     true, // LLM phases only; keeps the exploit executor out
		Format:     "md",
		Provider:   "openai",
		APIKey:     "budget-test-key",
		MaxCostUSD: budgetCapUSD,
	}
}

// The sequential (default) path must stop starting NEW provider calls once
// the cap is reached. Each call costs $0.52 against a $0.01 cap, so the cap
// fires right after the recon analysis: classification, planning and
// execution must be skipped, while the report still generates on the partial
// state (one exec-summary call, zero per-finding remediation calls) — the
// same wind-down semantics as the swarm path.
func TestSequentialBudgetCapStopsNewProviderCalls(t *testing.T) {
	bs := newBudgetTestServer(t)
	runner := newBudgetTestRunner(t, bs)
	ec := &budgetEventCollector{}

	cc := budgetTestCampaignConfig()
	cc.OutputDir = t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if err := runner.Run(ctx, cc, ec.onEvent); err != nil {
		t.Fatalf("sequential run failed: %v", err)
	}

	if caps := ec.detailsContaining("cost cap $0.01 reached"); len(caps) == 0 {
		t.Fatalf("no cost-cap wind-down event emitted; events did not record enforcement")
	}
	if n := bs.stage("classify-batch"); n != 0 {
		t.Errorf("cap reached during recon, but classification still made %d LLM call(s)", n)
	}
	if n := bs.stage("report-remediation"); n != 0 {
		t.Errorf("cap reached during recon, but the report still made %d per-finding remediation call(s)", n)
	}
	if n := bs.stage("report-exec-summary"); n != 1 {
		t.Errorf("report on partial state: want exactly 1 exec-summary call, got %d", n)
	}
	if total := bs.total(); total > 3 { // recon (+ parse-retry headroom) + exec summary
		t.Errorf("sequential run made %d LLM calls against a cap exceeded on call #1 (want <= 3)", total)
	}
	if costs := ec.detailsContaining("total spent"); len(costs) == 0 {
		t.Errorf("no final cost summary emitted")
	}
}

// Control: the swarm path with the same cap must wind down via its cost-cap
// enforcement (llm.NewMeter + 3s ticker) — behavior unchanged by the
// sequential fix.
func TestSwarmBudgetCapWindDownUnchanged(t *testing.T) {
	bs := newBudgetTestServer(t)
	runner := newBudgetTestRunner(t, bs)
	ec := &budgetEventCollector{}

	cc := budgetTestCampaignConfig()
	cc.OutputDir = t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if err := runner.RunSwarm(ctx, cc, ec.onEvent); err != nil {
		t.Fatalf("swarm control run failed: %v", err)
	}

	caps := ec.detailsContaining("cost cap $0.01 reached")
	if len(caps) == 0 {
		t.Fatalf("swarm control finished without its cost-cap wind-down event — swarm enforcement regressed")
	}
	if bs.total() == 0 {
		t.Fatalf("swarm control made no LLM calls — fake provider wiring broken")
	}
}

// With no cap set (the default), the meter must not interfere: the
// sequential pipeline runs every phase end to end — all 45 findings get
// classified and remediated — and no cost-cap events appear.
func TestSequentialNoBudgetCapRunsFullPipeline(t *testing.T) {
	bs := newBudgetTestServer(t)
	runner := newBudgetTestRunner(t, bs)
	ec := &budgetEventCollector{}

	cc := budgetTestCampaignConfig()
	cc.MaxCostUSD = 0 // unset: no cap
	cc.OutputDir = t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if err := runner.Run(ctx, cc, ec.onEvent); err != nil {
		t.Fatalf("sequential run failed: %v", err)
	}

	if n := bs.stage("recon-analyze"); n != 1 {
		t.Errorf("recon analysis calls: want 1, got %d", n)
	}
	if n := bs.stage("classify-batch"); n != 3 { // 45 findings / batch size 20
		t.Errorf("classify batch calls: want 3, got %d", n)
	}
	if n := bs.stage("report-remediation"); n != 45 {
		t.Errorf("remediation calls: want 45 (one per finding), got %d", n)
	}
	if caps := ec.detailsContaining("cost cap"); len(caps) != 0 {
		t.Errorf("cost-cap events emitted with no cap set: %v", caps)
	}
	if costs := ec.detailsContaining("total spent"); len(costs) == 0 {
		t.Errorf("no final cost summary emitted")
	}
}
