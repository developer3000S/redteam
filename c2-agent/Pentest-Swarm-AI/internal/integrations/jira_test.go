package integrations

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestJiraCreateIssueSuccess(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content-type = %q", ct)
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"key":"SEC-42"}`))
	}))
	defer srv.Close()

	c := NewJiraClient(srv.URL, "token", "SEC", "")
	key, err := c.CreateIssue(context.Background(), pipeline.ClassifiedFinding{
		Title:    "XSS",
		Severity: pipeline.SeverityHigh,
		Target:   "example.com",
	})
	if err != nil {
		t.Fatalf("CreateIssue: %v", err)
	}
	if key != "SEC-42" {
		t.Errorf("key = %q want SEC-42", key)
	}
	fields, _ := gotBody["fields"].(map[string]any)
	if fields == nil {
		t.Fatalf("payload missing fields: %v", gotBody)
	}
	if s, _ := fields["summary"].(string); !strings.Contains(s, "XSS") {
		t.Errorf("summary = %v want to contain title", fields["summary"])
	}
}

func TestJiraCreateIssueDecodeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{not valid json`))
	}))
	defer srv.Close()

	c := NewJiraClient(srv.URL, "token", "SEC", "Task")
	_, err := c.CreateIssue(context.Background(), pipeline.ClassifiedFinding{Title: "x"})
	if err == nil {
		t.Fatal("expected a decode error for malformed Jira response")
	}
	if !strings.Contains(err.Error(), "decoding Jira response") {
		t.Errorf("error = %v want decode error", err)
	}
}

func TestJiraCreateIssueTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close() // closed server -> connection refused

	c := NewJiraClient(srv.URL, "token", "SEC", "")
	if _, err := c.CreateIssue(context.Background(), pipeline.ClassifiedFinding{Title: "x"}); err == nil {
		t.Fatal("expected a transport error")
	}
}

func TestSeverityToPriority(t *testing.T) {
	tests := []struct {
		sev  pipeline.Severity
		want string
	}{
		{pipeline.SeverityCritical, "Highest"},
		{pipeline.SeverityHigh, "High"},
		{pipeline.SeverityMedium, "Medium"},
		{pipeline.SeverityLow, "Low"},
		{pipeline.Severity("unknown"), "Lowest"},
	}
	for _, tt := range tests {
		if got := severityToPriority(tt.sev); got != tt.want {
			t.Errorf("severityToPriority(%q) = %q want %q", tt.sev, got, tt.want)
		}
	}
}

func TestNewJiraClientDefaultIssueType(t *testing.T) {
	c := NewJiraClient("http://x", "t", "P", "")
	if c.issueType != "Bug" {
		t.Errorf("default issueType = %q want Bug", c.issueType)
	}
}
