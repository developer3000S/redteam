package httpapi

import (
	"net/http"
	"testing"
)

func TestVersion(t *testing.T) {
	srv := newTestServer(t, nil)
	var body map[string]string
	if status := getJSON(t, srv.URL+"/api/v1/version", &body); status != http.StatusOK {
		t.Fatalf("status = %d want 200", status)
	}
	// go_version is always available.
	if body["go_version"] == "" {
		t.Errorf("version should report go_version, got %+v", body)
	}
}

func TestHealthThroughHandler(t *testing.T) {
	srv := newTestServer(t, nil)
	var body map[string]string
	if status := getJSON(t, srv.URL+"/api/v1/health", &body); status != http.StatusOK {
		t.Fatalf("health status = %d want 200", status)
	}
	if body["status"] != "ok" {
		t.Errorf("health body = %v", body)
	}
}
