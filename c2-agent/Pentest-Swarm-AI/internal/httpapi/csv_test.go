package httpapi

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func TestGetFindingsCSV(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "example.com", []pipeline.ReportFinding{
			{Title: "SQL Injection", Severity: pipeline.SeverityCritical, CWE: "CWE-89"},
			{Title: "Reflected XSS", Severity: pipeline.SeverityMedium, CWE: "CWE-79"},
		})
	})

	resp := httpGet(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings.csv")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("content-type = %q want text/csv", ct)
	}
	b, _ := io.ReadAll(resp.Body)
	out := string(b)
	// Header row + 2 finding rows.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected header + 2 rows, got %d lines:\n%s", len(lines), out)
	}
	if !strings.Contains(out, "SQL Injection") || !strings.Contains(out, "Reflected XSS") {
		t.Errorf("CSV missing finding titles:\n%s", out)
	}
}

func TestGetFindingsCSVNoReport404(t *testing.T) {
	var id uuid.UUID
	srv := newTestServer(t, func(ctx context.Context, s store.CampaignStore) {
		id = seedCampaign(ctx, s, "run", "x", nil)
	})
	if status := getJSON(t, srv.URL+"/api/v1/campaigns/"+id.String()+"/findings.csv", nil); status != http.StatusNotFound {
		t.Errorf("no report should be 404, got %d", status)
	}
}
