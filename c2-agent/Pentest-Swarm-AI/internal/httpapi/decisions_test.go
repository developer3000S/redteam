package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decisionlog"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

type decisionsResp struct {
	Decisions []decisionlog.Decision `json:"decisions"`
	Count     int                    `json:"count"`
}

func seedDecisions(ctx context.Context, s store.CampaignStore) uuid.UUID {
	id := uuid.New()
	base := time.Now().UTC().Truncate(time.Second)
	_ = s.SaveDecisions(ctx, id, []decisionlog.Decision{
		{ID: uuid.New(), Time: base.Add(-2 * time.Minute), Agent: "recon", Action: "enumerate", TokensUsed: 100},
		{ID: uuid.New(), Time: base, Agent: "exploit", Action: "replay", TokensUsed: 250},
		{ID: uuid.New(), Time: base.Add(-1 * time.Minute), Agent: "recon", Action: "probe", TokensUsed: 50},
	})
	return id
}

func TestGetDecisions(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) { id = seedDecisions(ctx, s) })

	var body decisionsResp
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/decisions", &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if body.Count != 3 {
		t.Fatalf("count = %d want 3", body.Count)
	}
	// Most-recent-first.
	if body.Decisions[0].Agent != "exploit" {
		t.Errorf("first decision agent = %q want exploit", body.Decisions[0].Agent)
	}
}

func TestGetDecisionsFilterByAgentAndLimit(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) { id = seedDecisions(ctx, s) })

	var byAgent decisionsResp
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/decisions?agent=recon", &byAgent)
	if byAgent.Count != 2 {
		t.Errorf("agent=recon count = %d want 2", byAgent.Count)
	}
	for _, d := range byAgent.Decisions {
		if d.Agent != "recon" {
			t.Errorf("filter leaked agent %q", d.Agent)
		}
	}

	var limited decisionsResp
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/decisions?limit=1", &limited)
	if limited.Count != 1 {
		t.Errorf("limit=1 count = %d want 1", limited.Count)
	}
}

func TestGetDecisionsEmptyAndBadUUID(t *testing.T) {
	srv := newTestServer(t, nil)
	var body decisionsResp
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+uuid.New().String()+"/decisions", &body); status != http.StatusOK {
		t.Fatalf("unknown campaign decisions should be 200 empty, got %d", status)
	}
	if body.Count != 0 {
		t.Errorf("expected empty, got %d", body.Count)
	}
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/bad/decisions", nil); status != http.StatusBadRequest {
		t.Errorf("bad UUID should be 400, got %d", status)
	}
}
