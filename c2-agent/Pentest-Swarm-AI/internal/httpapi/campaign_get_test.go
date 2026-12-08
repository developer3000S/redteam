package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func TestGetCampaign(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run-1", "acme.example.com", []pipeline.ReportFinding{
			{Title: "SQLi", Severity: pipeline.SeverityCritical},
			{Title: "XSS", Severity: pipeline.SeverityMedium},
		})
	})

	var body struct {
		Campaign pipeline.Campaign `json:"campaign"`
		Summary  struct {
			FindingCount int `json:"finding_count"`
		} `json:"summary"`
	}
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String(), &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if body.Campaign.Name != "run-1" || body.Campaign.Target != "acme.example.com" {
		t.Errorf("campaign body wrong: %+v", body.Campaign)
	}
	if body.Summary.FindingCount != 2 {
		t.Errorf("finding_count = %d want 2", body.Summary.FindingCount)
	}
}

func TestGetCampaignUnknown404(t *testing.T) {
	srv := newTestServer(t, nil)
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+uuid.New().String(), nil); status != http.StatusNotFound {
		t.Errorf("unknown campaign should be 404, got %d", status)
	}
}

func TestGetCampaignBadUUID400(t *testing.T) {
	srv := newTestServer(t, nil)
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/not-a-uuid", nil); status != http.StatusBadRequest {
		t.Errorf("bad UUID should be 400, got %d", status)
	}
}
