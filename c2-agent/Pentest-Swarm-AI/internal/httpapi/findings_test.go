package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func findingsFixture() []pipeline.ReportFinding {
	return []pipeline.ReportFinding{
		{Title: "SQL Injection", Severity: pipeline.SeverityCritical, CWE: "CWE-89", OWASP: "A03:2021 Injection", Verified: true, AffectedComponents: []string{"https://a.example.com/x"}},
		{Title: "Reflected XSS", Severity: pipeline.SeverityMedium, CWE: "CWE-79", OWASP: "A03:2021 Injection", AffectedComponents: []string{"https://a.example.com/y"}},
		{Title: "Clickjacking", Severity: pipeline.SeverityLow, CWE: "CWE-1021", AffectedComponents: []string{"https://b.example.com/z"}},
	}
}

func TestGetFindingsFilterBySeverity(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", findingsFixture())
	})

	var page pipeline.FindingsPage
	status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?min_severity=high", &page)
	if status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	// Only the critical SQLi clears a "high" floor.
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].Title != "SQL Injection" {
		t.Errorf("min_severity=high wrong: total=%d items=%+v", page.Total, page.Items)
	}
}

func TestGetFindingsVerifiedAndCWE(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", findingsFixture())
	})

	var page pipeline.FindingsPage
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?verified=true", &page)
	if page.Total != 1 || page.Items[0].Title != "SQL Injection" {
		t.Errorf("verified=true wrong: %+v", page)
	}

	var byCWE pipeline.FindingsPage
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?cwe=79", &byCWE)
	if byCWE.Total != 1 || byCWE.Items[0].CWE != "CWE-79" {
		t.Errorf("cwe=79 wrong: %+v", byCWE)
	}
}

func TestGetFindingsSearchAndHost(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", findingsFixture())
	})

	var bySearch pipeline.FindingsPage
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?q=injection", &bySearch)
	if bySearch.Total != 1 || bySearch.Items[0].Title != "SQL Injection" {
		t.Errorf("q=injection wrong: %+v", bySearch)
	}

	var byHost pipeline.FindingsPage
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?host=b.example.com", &byHost)
	if byHost.Total != 1 || byHost.Items[0].Title != "Clickjacking" {
		t.Errorf("host filter wrong: %+v", byHost)
	}
}

func TestGetFindingsPagination(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", findingsFixture())
	})

	var p1 pipeline.FindingsPage
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?size=2&page=1", &p1)
	if p1.Total != 3 || p1.Pages != 2 || len(p1.Items) != 2 {
		t.Errorf("page 1 wrong: %+v", p1)
	}
	// Severity sort: critical first on page 1.
	if p1.Items[0].Severity != pipeline.SeverityCritical {
		t.Errorf("page should be severity-sorted, got %q first", p1.Items[0].Severity)
	}

	var p2 pipeline.FindingsPage
	getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?size=2&page=2", &p2)
	if len(p2.Items) != 1 {
		t.Errorf("page 2 should have the remaining 1 item, got %d", len(p2.Items))
	}
}

func TestGetFindingsBadParams(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", findingsFixture())
	})
	for _, p := range []string{"verified=maybe", "page=x", "size=y"} {
		if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings?"+p, nil); status != http.StatusBadRequest {
			t.Errorf("%s should be 400, got %d", p, status)
		}
	}
}
