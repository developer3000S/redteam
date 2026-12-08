package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

type weaknessesResp struct {
	Weaknesses []store.Weakness `json:"weaknesses"`
	Count      int              `json:"count"`
}

func TestGetWeaknesses(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = uuid.New()
		_ = s.SaveCampaign(ctx, pipeline.Campaign{ID: id, Name: "run"})
		_, _ = s.UpsertFindings(ctx, id, []pipeline.ReportFinding{
			{Title: "SQLi", Severity: pipeline.SeverityCritical, CWE: "CWE-89", AffectedComponents: []string{"https://x/a"}},
			{Title: "XSS", Severity: pipeline.SeverityMedium, CWE: "CWE-79", AffectedComponents: []string{"https://x/b"}},
		})
		// Re-seeing SQLi should not add a row (dedup); it bumps seen_count.
		_, _ = s.UpsertFindings(ctx, id, []pipeline.ReportFinding{
			{Title: "SQLi again", Severity: pipeline.SeverityCritical, CWE: "CWE-89", AffectedComponents: []string{"https://x/a"}},
		})
	})

	var body weaknessesResp
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/weaknesses", &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if body.Count != 2 {
		t.Fatalf("expected 2 tracked weaknesses, got %d", body.Count)
	}
	for _, w := range body.Weaknesses {
		if w.Status != store.StatusOpen {
			t.Errorf("weakness %q status = %q want open", w.Title, w.Status)
		}
	}
}

func TestGetWeaknessesEmpty(t *testing.T) {
	srv := newTestServer(t, nil)
	var body weaknessesResp
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+uuid.New().String()+"/weaknesses", &body); status != http.StatusOK {
		t.Fatalf("unknown campaign weaknesses should be 200 empty, got %d", status)
	}
	if body.Count != 0 || len(body.Weaknesses) != 0 {
		t.Errorf("expected empty weaknesses, got %+v", body)
	}
}

func TestGetWeaknessesBadUUID400(t *testing.T) {
	srv := newTestServer(t, nil)
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/nope/weaknesses", nil); status != http.StatusBadRequest {
		t.Errorf("bad UUID should be 400, got %d", status)
	}
}
