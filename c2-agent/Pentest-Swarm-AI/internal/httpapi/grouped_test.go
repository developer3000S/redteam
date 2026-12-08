package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

type groupedResp struct {
	By          string                              `json:"by"`
	Groups      map[string][]pipeline.ReportFinding `json:"groups"`
	GroupCounts map[string]int                      `json:"group_counts"`
}

func TestGetGroupedByOWASP(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", []pipeline.ReportFinding{
			{Title: "SQLi", OWASP: "A03:2021 Injection"},
			{Title: "XSS", OWASP: "A03:2021 Injection"},
			{Title: "Mystery"}, // no OWASP -> Unmapped
		})
	})

	var body groupedResp
	// default by=owasp
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/grouped", &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if body.By != "owasp" {
		t.Errorf("by = %q want owasp", body.By)
	}
	if body.GroupCounts["A03:2021 Injection"] != 2 {
		t.Errorf("injection group count = %d want 2", body.GroupCounts["A03:2021 Injection"])
	}
	if body.GroupCounts["Unmapped"] != 1 {
		t.Errorf("unmapped group count = %d want 1", body.GroupCounts["Unmapped"])
	}
}

func TestGetGroupedByHost(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", []pipeline.ReportFinding{
			{Title: "A", AffectedComponents: []string{"https://a.example.com/x"}},
			{Title: "B", AffectedComponents: []string{"https://a.example.com/y"}},
			{Title: "C", AffectedComponents: []string{"https://b.example.com/z"}},
		})
	})
	var body groupedResp
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/grouped?by=host", &body)
	if body.By != "host" {
		t.Errorf("by = %q want host", body.By)
	}
	if body.GroupCounts["a.example.com"] != 2 || body.GroupCounts["b.example.com"] != 1 {
		t.Errorf("host group counts wrong: %+v", body.GroupCounts)
	}
}

func TestGetGroupedBadBy400(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", []pipeline.ReportFinding{{Title: "x"}})
	})
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/grouped?by=color", nil); status != http.StatusBadRequest {
		t.Errorf("unknown by should be 400, got %d", status)
	}
}
