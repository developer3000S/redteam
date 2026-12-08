package integrations

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestComputeHMAC(t *testing.T) {
	// Deterministic, known-answer vector for HMAC-SHA256.
	// echo -n "hello" | openssl dgst -sha256 -hmac "key"
	const want = "9307b3b915efb5171ff14d8cb55fbcc798c6c0ef1456d66ded1a6aa723a58b7b"
	if got := computeHMAC([]byte("hello"), "key"); got != want {
		t.Errorf("computeHMAC = %q want %q", got, want)
	}
}

func TestWebhookShouldSend(t *testing.T) {
	s := NewWebhookSender(nil)
	tests := []struct {
		name   string
		cfg    WebhookConfig
		event  string
		expect bool
	}{
		{"no filter sends all", WebhookConfig{}, "finding", true},
		{"matching event", WebhookConfig{Events: []string{"finding"}}, "finding", true},
		{"wildcard", WebhookConfig{Events: []string{"*"}}, "anything", true},
		{"non-matching event", WebhookConfig{Events: []string{"other"}}, "finding", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.shouldSend(tt.cfg, tt.event); got != tt.expect {
				t.Errorf("shouldSend = %v want %v", got, tt.expect)
			}
		})
	}
}

// TestWebhookSendDelivers verifies Send delivers a matching event with the
// expected HMAC signature header. The handler signals over a channel so the
// test is deterministic and needs no sleeps.
func TestWebhookSendDelivers(t *testing.T) {
	type received struct {
		signature string
		body      []byte
	}
	got := make(chan received, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{signature: r.Header.Get("X-Autopentest-Signature"), body: body}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	const secret = "shh"
	sender := NewWebhookSender([]WebhookConfig{{
		URL:    srv.URL,
		Secret: secret,
		Events: []string{"finding"},
	}})
	sender.Send(WebhookEvent{EventType: "finding", Data: map[string]string{"k": "v"}})

	select {
	case r := <-got:
		want := "sha256=" + computeHMAC(r.body, secret)
		if r.signature != want {
			t.Errorf("signature = %q want %q", r.signature, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("webhook was not delivered")
	}
}

// TestWebhookSendSkipsNonMatching ensures a non-subscribed event is not
// delivered.
func TestWebhookSendSkipsNonMatching(t *testing.T) {
	hit := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sender := NewWebhookSender([]WebhookConfig{{URL: srv.URL, Events: []string{"other"}}})
	sender.Send(WebhookEvent{EventType: "finding"})

	select {
	case <-hit:
		t.Fatal("non-matching event should not be delivered")
	case <-time.After(200 * time.Millisecond):
		// expected: nothing delivered
	}
}
