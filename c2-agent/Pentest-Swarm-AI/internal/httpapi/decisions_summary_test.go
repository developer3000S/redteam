package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decisionlog"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func TestGetDecisionsSummary(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) { id = seedDecisions(ctx, s) })

	var sum decisionlog.Summary
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/decisions/summary", &sum); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if sum.Total != 3 {
		t.Errorf("total = %d want 3", sum.Total)
	}
	if sum.ByAgent["recon"] != 2 || sum.ByAgent["exploit"] != 1 {
		t.Errorf("by_agent wrong: %+v", sum.ByAgent)
	}
	if sum.TotalTokens != 400 { // 100 + 250 + 50
		t.Errorf("total_tokens = %d want 400", sum.TotalTokens)
	}
}

func TestGetDecisionsSummaryEmpty(t *testing.T) {
	srv := newTestServer(t, nil)
	var sum decisionlog.Summary
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+uuid.New().String()+"/decisions/summary", &sum); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if sum.Total != 0 || sum.TotalTokens != 0 {
		t.Errorf("empty summary wrong: %+v", sum)
	}
}

func TestGetDecisionsSummaryBadUUID(t *testing.T) {
	srv := newTestServer(t, nil)
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/nope/decisions/summary", nil); status != http.StatusBadRequest {
		t.Errorf("bad UUID should be 400, got %d", status)
	}
}
