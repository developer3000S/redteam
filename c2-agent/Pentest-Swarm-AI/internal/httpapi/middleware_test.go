package httpapi

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

func TestMountFlowsThroughLoggingToHandler(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	srv := httptest.NewServer(Mount(s, logger))
	t.Cleanup(srv.Close)

	// Request flows through the middleware to the health handler.
	resp := httpGet(t, srv.URL+"/api/v1/health")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health through middleware = %d want 200", resp.StatusCode)
	}

	// The middleware logged the request with the captured status.
	logged := buf.String()
	if !strings.Contains(logged, "/api/v1/health") || !strings.Contains(logged, "status=200") {
		t.Errorf("middleware did not log the request: %q", logged)
	}
	if !strings.Contains(logged, "method=GET") {
		t.Errorf("log missing method: %q", logged)
	}
}

func TestMountNilLoggerDoesNotPanic(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	srv := httptest.NewServer(Mount(s, nil)) // nil -> slog.Default()
	t.Cleanup(srv.Close)
	resp := httpGet(t, srv.URL+"/api/v1/health")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d want 200", resp.StatusCode)
	}
}

// LoggingMiddleware must capture a non-200 status (e.g. a 404) for the log.
func TestLoggingMiddlewareCapturesErrorStatus(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	h := LoggingMiddleware(logger, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/x", http.NoBody))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d want 404", rec.Code)
	}
	if !strings.Contains(buf.String(), "status=404") {
		t.Errorf("middleware should log the 404 status: %q", buf.String())
	}
}
