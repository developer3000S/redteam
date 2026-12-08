package httpapi

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func TestGetStats(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", []pipeline.ReportFinding{
			{Title: "SQLi", Severity: pipeline.SeverityCritical, OWASP: "A03:2021 Injection", Verified: true},
			{Title: "XSS", Severity: pipeline.SeverityHigh, OWASP: "A03:2021 Injection"},
			{Title: "Info", Severity: pipeline.SeverityMedium},
		})
	})

	var body struct {
		Summary   pipeline.FindingsSummary `json:"summary"`
		StatsLine string                   `json:"stats_line"`
	}
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/stats", &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if body.Summary.Total != 3 {
		t.Errorf("total = %d want 3", body.Summary.Total)
	}
	if body.Summary.BySeverity[pipeline.SeverityCritical] != 1 || body.Summary.BySeverity[pipeline.SeverityHigh] != 1 {
		t.Errorf("severity counts wrong: %+v", body.Summary.BySeverity)
	}
	if body.Summary.Verified != 1 {
		t.Errorf("verified = %d want 1", body.Summary.Verified)
	}
	if !strings.Contains(body.StatsLine, "3 findings") || !strings.Contains(body.StatsLine, "1 verified") {
		t.Errorf("stats_line wrong: %q", body.StatsLine)
	}
}

func TestGetStatsNoReport404(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "x", nil)
	})
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/stats", nil); status != http.StatusNotFound {
		t.Errorf("no report should be 404, got %d", status)
	}
}
