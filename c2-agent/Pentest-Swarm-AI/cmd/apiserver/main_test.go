package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

// TestNewAPIServerWiring proves the server's handler composes end to end: a
// seeded in-memory store, served through newAPIServer's handler, answers the
// campaigns endpoint with the seeded data.
func TestNewAPIServerWiring(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	ctx := context.Background()
	cid := uuid.New()
	if err := s.SaveCampaign(ctx, pipeline.Campaign{ID: cid, Name: "run-1", Target: "acme.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(ctx, cid, &pipeline.PentestReport{ID: uuid.New(), CampaignID: cid,
		Findings: []pipeline.ReportFinding{{Title: "SQLi", Severity: pipeline.SeverityCritical}}}); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	apiSrv := newAPIServer(s, ":0", logger)

	// Serve the configured handler without binding a real port.
	ts := httptest.NewServer(apiSrv.Handler)
	t.Cleanup(ts.Close)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/campaigns", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d want 200", resp.StatusCode)
	}

	var body struct {
		Campaigns []store.CampaignSummary `json:"campaigns"`
		Count     int                     `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 || len(body.Campaigns) != 1 {
		t.Fatalf("expected 1 campaign, got %+v", body)
	}
	if body.Campaigns[0].Name != "run-1" || body.Campaigns[0].FindingCount != 1 {
		t.Errorf("campaign wiring wrong: %+v", body.Campaigns[0])
	}
}

func TestEnvOr(t *testing.T) {
	t.Setenv("APISERVER_TEST_KEY", "")
	if got := envOr("APISERVER_TEST_KEY", "def", nil); got != "def" {
		t.Errorf("unset should give default, got %q", got)
	}
	t.Setenv("APISERVER_TEST_KEY", "8081")
	if got := envOr("APISERVER_TEST_KEY", ":8080", func(p string) string { return ":" + p }); got != ":8081" {
		t.Errorf("transform not applied, got %q", got)
	}
}
