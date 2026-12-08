package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func corsServer(t *testing.T, origins ...string) *httptest.Server {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(Mount(s, logger, WithCORS(origins...)))
	t.Cleanup(func() {
		srv.Close()
		_ = s.Close()
	})
	return srv
}

func doReq(t *testing.T, method, url, origin string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, url, http.NoBody)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestCORSAllowedOrigin(t *testing.T) {
	srv := corsServer(t, "https://ui.example.com")
	resp := doReq(t, http.MethodGet, srv.URL+"/api/v1/health", "https://ui.example.com")
	defer func() { _ = resp.Body.Close() }()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://ui.example.com" {
		t.Errorf("ACAO = %q want the allowed origin", got)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d want 200", resp.StatusCode)
	}
}

func TestCORSDisallowedOrigin(t *testing.T) {
	srv := corsServer(t, "https://ui.example.com")
	resp := doReq(t, http.MethodGet, srv.URL+"/api/v1/health", "https://evil.example.com")
	defer func() { _ = resp.Body.Close() }()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("disallowed origin should get no ACAO, got %q", got)
	}
}

func TestCORSPreflight(t *testing.T) {
	srv := corsServer(t, "*")
	resp := doReq(t, http.MethodOptions, srv.URL+"/api/v1/campaigns", "https://anything.example.com")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("preflight status = %d want 204", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("wildcard ACAO = %q want *", got)
	}
	if m := resp.Header.Get("Access-Control-Allow-Methods"); m == "" {
		t.Error("preflight should advertise allowed methods")
	}
}

func TestMountWithoutCORS(t *testing.T) {
	// No WithCORS option -> no CORS headers at all.
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(Mount(s, logger))
	t.Cleanup(func() {
		srv.Close()
		_ = s.Close()
	})
	resp := doReq(t, http.MethodGet, srv.URL+"/api/v1/health", "https://ui.example.com")
	defer func() { _ = resp.Body.Close() }()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("no CORS configured should emit no ACAO, got %q", got)
	}
}
