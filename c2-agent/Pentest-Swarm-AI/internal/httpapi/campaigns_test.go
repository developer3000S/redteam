package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

type campaignsResp struct {
	Campaigns []store.CampaignSummary `json:"campaigns"`
	Count     int                     `json:"count"`
}

func TestListCampaignsOrderingAndLimit(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Second)
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		_ = s.SaveCampaign(ctx, pipeline.Campaign{ID: uuid.New(), Name: "old", CreatedAt: base.Add(-2 * time.Hour)})
		_ = s.SaveCampaign(ctx, pipeline.Campaign{ID: uuid.New(), Name: "new", CreatedAt: base})
		_ = s.SaveCampaign(ctx, pipeline.Campaign{ID: uuid.New(), Name: "mid", CreatedAt: base.Add(-1 * time.Hour)})
	})

	var body campaignsResp
	if status := getJSON(t, srv.URL+"/api/v1/campaigns", &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if body.Count != 3 || len(body.Campaigns) != 3 {
		t.Fatalf("expected 3 campaigns, got count=%d len=%d", body.Count, len(body.Campaigns))
	}
	if body.Campaigns[0].Name != "new" || body.Campaigns[2].Name != "old" {
		t.Errorf("wrong order: %s ... %s", body.Campaigns[0].Name, body.Campaigns[2].Name)
	}

	// limit applied.
	var limited campaignsResp
	getJSON(t, srv.URL+"/api/v1/campaigns?limit=1", &limited)
	if limited.Count != 1 || limited.Campaigns[0].Name != "new" {
		t.Errorf("limit=1 failed: %+v", limited)
	}
}

func TestListCampaignsEmpty(t *testing.T) {
	srv := newTestServer(t, nil)
	var body campaignsResp
	if status := getJSON(t, srv.URL+"/api/v1/campaigns", &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	if body.Count != 0 || len(body.Campaigns) != 0 {
		t.Errorf("empty store should list nothing: %+v", body)
	}
}

func TestListCampaignsBadLimit(t *testing.T) {
	srv := newTestServer(t, nil)
	if status := getJSON(t, srv.URL+"/api/v1/campaigns?limit=abc", nil); status != http.StatusBadRequest {
		t.Errorf("bad limit should be 400, got %d", status)
	}
}
