package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
)

// newAPIKeyApp builds a Fiber app guarded by apiKeyMiddleware with a single
// route, used by the middleware tests below.
func newAPIKeyApp(path string) *fiber.App {
	app := fiber.New()
	app.Use(apiKeyMiddleware("secret"))
	app.Get(path, func(c *fiber.Ctx) error {
		return c.SendString("ok")
	})
	return app
}

// testStatus issues req against app and returns the response status, always
// closing the body so the test leaks nothing.
func testStatus(t *testing.T, app *fiber.App, req *http.Request) int {
	t.Helper()
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

// TestAPIKeyMiddleware_AllowsHealthWithoutKey ensures the /api/v1/health
// endpoint stays reachable without authentication so load-balancer
// probes don't need the key distributed to every LB instance. See #44.5.
func TestAPIKeyMiddleware_AllowsHealthWithoutKey(t *testing.T) {
	app := newAPIKeyApp("/api/v1/health")

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/health", http.NoBody)
	if status := testStatus(t, app, req); status != http.StatusOK {
		t.Fatalf("/health should be 200 without key; got %d", status)
	}
}

// TestAPIKeyMiddleware_RejectsMissingKey covers the negative path: a
// request to any non-health endpoint without the X-API-Key header
// gets 401.
func TestAPIKeyMiddleware_RejectsMissingKey(t *testing.T) {
	app := newAPIKeyApp("/api/v1/campaigns")

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/campaigns", http.NoBody)
	if status := testStatus(t, app, req); status != http.StatusUnauthorized {
		t.Fatalf("missing key should be 401; got %d", status)
	}
}

// TestAPIKeyMiddleware_RejectsWrongKey covers the equally-important
// case where the caller supplied a key but it doesn't match.
func TestAPIKeyMiddleware_RejectsWrongKey(t *testing.T) {
	app := newAPIKeyApp("/api/v1/campaigns")

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/campaigns", http.NoBody)
	req.Header.Set("X-API-Key", "wrong-key")
	if status := testStatus(t, app, req); status != http.StatusUnauthorized {
		t.Fatalf("wrong key should be 401; got %d", status)
	}
}

// TestAPIKeyMiddleware_AllowsCorrectKey is the happy path.
func TestAPIKeyMiddleware_AllowsCorrectKey(t *testing.T) {
	app := newAPIKeyApp("/api/v1/campaigns")

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/campaigns", http.NoBody)
	req.Header.Set("X-API-Key", "secret")
	if status := testStatus(t, app, req); status != http.StatusOK {
		t.Fatalf("correct key should be 200; got %d", status)
	}
}

// TestAPIKeyMiddleware_LengthMismatchStillRejects guards against the
// classic constant-time comparison pitfall where short inputs can short-
// circuit. Even an empty key shouldn't bypass the gate.
func TestAPIKeyMiddleware_LengthMismatchStillRejects(t *testing.T) {
	app := newAPIKeyApp("/api/v1/campaigns")

	for _, k := range []string{"", "s", "secretX"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/campaigns", http.NoBody)
		if k != "" {
			req.Header.Set("X-API-Key", k)
		}
		if status := testStatus(t, app, req); status != http.StatusUnauthorized {
			t.Errorf("length-mismatch key %q should be 401; got %d", k, status)
		}
	}
}
