package dashboard

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHandleIndexServesHTML(t *testing.T) {
	s := New("")
	rec := httptest.NewRecorder()
	s.handleIndex(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("content-type = %q, want text/html", ct)
	}
	if rec.Body.Len() == 0 {
		t.Error("index body should be non-empty")
	}
}

func TestHandleIndexNotFoundForOtherPaths(t *testing.T) {
	s := New("")
	rec := httptest.NewRecorder()
	s.handleIndex(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/nope", http.NoBody))
	if rec.Code != http.StatusNotFound {
		t.Errorf("non-root path should 404, got %d", rec.Code)
	}
}

func TestHandleStopFiresCallbackOnce(t *testing.T) {
	s := New("")
	fired := 0
	s.OnStop(func() { fired++ })

	post := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.handleStop(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/stop", http.NoBody))
		return rec
	}
	rec := post()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("stop should return ok json, got %d %q", rec.Code, rec.Body.String())
	}
	post() // second press
	if fired != 1 {
		t.Errorf("stop callback should fire exactly once, fired %d", fired)
	}
}

func TestHandleStopRejectsGet(t *testing.T) {
	s := New("")
	rec := httptest.NewRecorder()
	s.handleStop(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/stop", http.NoBody))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /api/stop should be 405, got %d", rec.Code)
	}
}

func TestPublishFindingDedupsByTitle(t *testing.T) {
	s := New("")
	s.PublishFinding(Event{Title: "SQL Injection in /login"})
	s.PublishFinding(Event{Title: "sql injection in /login"}) // same, different case
	s.PublishFinding(Event{Title: "XSS in /search"})

	s.mu.Lock()
	findings := 0
	for _, e := range s.buffer {
		if e.Kind == "finding" {
			findings++
		}
	}
	s.mu.Unlock()
	if findings != 2 {
		t.Errorf("expected 2 unique findings after dedup, got %d", findings)
	}
}

func TestPublishFansOutToClientAndBuffers(t *testing.T) {
	s := New("")
	ch := make(chan Event, 4)
	s.mu.Lock()
	s.clients[ch] = struct{}{}
	s.mu.Unlock()

	s.Publish(Event{Kind: "log", Detail: "hello"})
	select {
	case e := <-ch:
		if e.Detail != "hello" {
			t.Errorf("fanned-out event = %+v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("event was not fanned out to the registered client")
	}
	s.mu.Lock()
	buffered := len(s.buffer)
	s.mu.Unlock()
	if buffered != 1 {
		t.Errorf("event should be buffered for late joiners, buffer=%d", buffered)
	}
}

func TestPublishBoundsBuffer(t *testing.T) {
	s := New("")
	for i := 0; i < 2100; i++ {
		s.Publish(Event{Kind: "log"})
	}
	s.mu.Lock()
	n := len(s.buffer)
	s.mu.Unlock()
	if n > 2000 {
		t.Errorf("buffer should be bounded at 2000, got %d", n)
	}
}

func TestPublishDoesNotBlockOnSlowClient(t *testing.T) {
	s := New("")
	slow := make(chan Event) // unbuffered, never read → would block if not dropped
	s.mu.Lock()
	s.clients[slow] = struct{}{}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.Publish(Event{Kind: "log"}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on a slow client instead of dropping")
	}
}

func TestHandleReportNoContentThenServes(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)

	// No report yet → 204.
	rec := httptest.NewRecorder()
	s.handleReport(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/report", http.NoBody))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 before any report, got %d", rec.Code)
	}

	// Write a report → served as JSON.
	body := `{"target":"example.com","findings":3}`
	if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s.handleReport(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/report", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 once a report exists, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "example.com") {
		t.Errorf("report body not served: %q", rec.Body.String())
	}
}

func TestNewestReportPicksMostRecent(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	old := filepath.Join(dir, "old.json")
	newer := filepath.Join(dir, "new.json")
	if err := os.WriteFile(old, []byte(`{"a":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte(`{"b":2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Make `newer` clearly more recent.
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(newer, future, future); err != nil {
		t.Fatal(err)
	}
	if got := s.newestReport(); got != newer {
		t.Errorf("newestReport = %q, want %q", got, newer)
	}
	// A non-JSON file is ignored.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := s.newestReport(); !strings.HasSuffix(got, ".json") {
		t.Errorf("newestReport should only pick .json, got %q", got)
	}
}

func TestHandleSummaryAggregates(t *testing.T) {
	s := New("")
	s.PublishFinding(Event{Title: "SQLi", Severity: "Critical", Verified: true})
	s.PublishFinding(Event{Title: "XSS", Severity: "high"})
	s.PublishFinding(Event{Title: "IDOR", Severity: "HIGH", Verified: true})
	s.Publish(Event{Kind: "chain", ChainID: "c1"})
	s.Publish(Event{Kind: "chain", ChainID: "c1"}) // same chain, counted once
	s.Publish(Event{Kind: "chain", ChainID: "c2"})

	rec := httptest.NewRecorder()
	s.handleSummary(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/summary", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var sum Summary
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("summary not valid JSON: %v", err)
	}
	if sum.Findings != 3 {
		t.Errorf("findings = %d, want 3", sum.Findings)
	}
	if sum.Verified != 2 {
		t.Errorf("verified = %d, want 2", sum.Verified)
	}
	if sum.BySeverity["high"] != 2 || sum.BySeverity["critical"] != 1 {
		t.Errorf("bySeverity wrong: %v", sum.BySeverity)
	}
	if sum.Chains != 2 {
		t.Errorf("distinct chains = %d, want 2", sum.Chains)
	}
}

// handleEvents is the SSE stream: it replays the buffer then streams live.
func TestHandleEventsReplaysBufferOverSSE(t *testing.T) {
	s := New("")
	s.Publish(Event{Kind: "log", Detail: "backlog-line"})

	srv := httptest.NewServer(http.HandlerFunc(s.handleEvents))
	defer srv.Close()

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, http.NoBody)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Errorf("content-type = %q, want text/event-stream", ct)
	}
	// Read the first SSE data frame (the replayed backlog event).
	line := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data: ") {
				line <- sc.Text()
				return
			}
		}
	}()
	select {
	case got := <-line:
		if !strings.Contains(got, "backlog-line") {
			t.Errorf("first SSE frame = %q, want the backlog event", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not receive the replayed SSE frame in time")
	}
}
