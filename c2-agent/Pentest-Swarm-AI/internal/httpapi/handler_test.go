package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

// newTestServer opens an in-memory store, lets the caller seed it, and returns a
// ready httptest server over the API handler.
func newTestServer(t *testing.T, seed func(context.Context, store.CampaignStore)) *httptest.Server {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if seed != nil {
		seed(context.Background(), s)
	}
	srv := httptest.NewServer(NewHandler(s))
	t.Cleanup(func() {
		srv.Close()
		_ = s.Close()
	})
	return srv
}

// httpGet issues a context-aware GET and fails the test on a transport error.
// The caller owns closing the returned body.
func httpGet(t *testing.T, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatalf("new request %s: %v", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return resp
}

// getJSON performs a GET and decodes the JSON body into v, returning the status.
func getJSON(t *testing.T, url string, v any) int {
	t.Helper()
	resp := httpGet(t, url)
	defer func() { _ = resp.Body.Close() }()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("decode %s: %v", url, err)
		}
	}
	return resp.StatusCode
}

func TestHealth(t *testing.T) {
	srv := newTestServer(t, nil)
	var body map[string]string
	status := getJSON(t, srv.URL+"/api/v1/health", &body)
	if status != http.StatusOK {
		t.Fatalf("health status = %d want 200", status)
	}
	if body["status"] != "ok" {
		t.Errorf("health body = %v", body)
	}
}

// seedCampaign is a small helper shared by endpoint tests.
func seedCampaign(ctx context.Context, s store.CampaignStore, name, target string, findings []pipeline.ReportFinding) uuid.UUID {
	id := uuid.New()
	_ = s.SaveCampaign(ctx, pipeline.Campaign{ID: id, Name: name, Target: target})
	if findings != nil {
		_ = s.SaveReport(ctx, id, &pipeline.PentestReport{ID: uuid.New(), CampaignID: id, Target: target, Findings: findings})
	}
	return id
}
