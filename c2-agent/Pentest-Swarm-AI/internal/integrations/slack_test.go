package integrations

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// captureSlack spins up a test webhook endpoint that records the last JSON
// payload it received.
func captureSlack(t *testing.T) (srv *httptest.Server, lastPayload map[string]string) {
	t.Helper()
	lastPayload = map[string]string{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &lastPayload)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, lastPayload
}

func TestSlackNotifications(t *testing.T) {
	started := time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)
	completed := started.Add(90 * time.Second)
	campaign := pipeline.Campaign{
		Target:      "example.com",
		Objective:   "find bugs",
		Mode:        pipeline.CampaignMode("safe"),
		StartedAt:   &started,
		CompletedAt: &completed,
	}
	finding := pipeline.ClassifiedFinding{
		Title:     "SQL Injection",
		Severity:  pipeline.SeverityCritical,
		CVSSScore: 9.8,
		Target:    "api.example.com",
	}

	tests := []struct {
		name string
		send func(ctx context.Context, c *SlackClient) error
		want []string
	}{
		{
			name: "campaign start",
			send: func(ctx context.Context, c *SlackClient) error {
				return c.NotifyCampaignStart(ctx, campaign)
			},
			want: []string{"Campaign started", "example.com", "find bugs"},
		},
		{
			name: "critical finding",
			send: func(ctx context.Context, c *SlackClient) error {
				return c.NotifyCriticalFinding(ctx, finding)
			},
			want: []string{"SQL Injection", "9.8", "api.example.com"},
		},
		{
			name: "campaign complete",
			send: func(ctx context.Context, c *SlackClient) error {
				return c.NotifyCampaignComplete(ctx, campaign, 3)
			},
			want: []string{"Campaign complete", "Findings: 3", "1m30s"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, last := captureSlack(t)
			c := NewSlackClient(srv.URL, "", "#sec")
			if err := tt.send(context.Background(), c); err != nil {
				t.Fatalf("send: %v", err)
			}
			text := last["text"]
			for _, sub := range tt.want {
				if !strings.Contains(text, sub) {
					t.Errorf("message %q missing %q", text, sub)
				}
			}
			if last["channel"] != "#sec" {
				t.Errorf("channel = %q want #sec", last["channel"])
			}
		})
	}
}

// TestSlackSendTransportError verifies a transport failure surfaces as an
// error rather than being swallowed.
func TestSlackSendTransportError(t *testing.T) {
	// No webhook and no bot token -> empty URL -> request cannot be sent.
	c := NewSlackClient("", "", "#sec")
	if err := c.NotifyCampaignStart(context.Background(), pipeline.Campaign{Target: "x"}); err == nil {
		t.Fatal("expected an error when no destination is configured")
	}
}

// TestSlackContextCanceled ensures the canceled context is honored.
func TestSlackContextCanceled(t *testing.T) {
	srv, _ := captureSlack(t)
	c := NewSlackClient(srv.URL, "", "#sec")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.NotifyCampaignStart(ctx, pipeline.Campaign{Target: "x"}); err == nil {
		t.Fatal("expected an error for a canceled context")
	}
}

func TestSeverityEmoji(t *testing.T) {
	tests := []struct {
		sev  pipeline.Severity
		want string
	}{
		{pipeline.SeverityCritical, ":red_circle:"},
		{pipeline.SeverityHigh, ":large_orange_circle:"},
		{pipeline.SeverityMedium, ":large_yellow_circle:"},
		{pipeline.SeverityLow, ":white_circle:"},
	}
	for _, tt := range tests {
		if got := severityEmoji(tt.sev); got != tt.want {
			t.Errorf("severityEmoji(%q) = %q want %q", tt.sev, got, tt.want)
		}
	}
}
