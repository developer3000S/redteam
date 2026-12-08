package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func TestGetReport(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "acme.example.com", []pipeline.ReportFinding{
			{Title: "SQLi", Severity: pipeline.SeverityCritical, CWE: "CWE-89"},
		})
	})

	var rep pipeline.PentestReport
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/report", &rep); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if rep.Target != "acme.example.com" || len(rep.Findings) != 1 || rep.Findings[0].Title != "SQLi" {
		t.Errorf("report body wrong: %+v", rep)
	}
}

func TestGetReportUnknown404(t *testing.T) {
	// Campaign with no stored report -> 404.
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "x", nil)
	})
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/report", nil); status != http.StatusNotFound {
		t.Errorf("no report should be 404, got %d", status)
	}
}

func TestGetReportBadUUID400(t *testing.T) {
	srv := newTestServer(t, nil)
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/xxx/report", nil); status != http.StatusBadRequest {
		t.Errorf("bad UUID should be 400, got %d", status)
	}
}
