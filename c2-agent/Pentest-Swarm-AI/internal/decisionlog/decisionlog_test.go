package decisionlog

import (
	"testing"
	"time"
)

func TestNewAndWithResult(t *testing.T) {
	d := New("recon", "port 8080 open", "probe /.env", "env files leak secrets").WithResult("decoy hit")
	if d.Agent != "recon" || d.Result != "decoy hit" || d.ID.String() == "" || d.Time.IsZero() {
		t.Fatalf("bad decision: %+v", d)
	}
}

func TestLogRecordRecentAndEviction(t *testing.T) {
	l := NewLog(3)
	for i := 0; i < 5; i++ {
		l.Record(New("a", "h", "act", "why"))
	}
	if l.Len() != 3 {
		t.Fatalf("expected bounded to 3, got %d", l.Len())
	}
	r := l.Recent(2)
	if len(r) != 2 {
		t.Fatalf("Recent(2) wrong: %d", len(r))
	}
	// newest-first: the last recorded is first
	if !r[0].Time.After(r[1].Time) && r[0].Time != r[1].Time {
		t.Error("Recent should be newest-first")
	}
}

func TestSubscribeReceivesAndUnsubscribe(t *testing.T) {
	l := NewLog(10)
	ch, cancel := l.Subscribe(4)
	l.Record(New("a", "h", "act", "why"))
	select {
	case d := <-ch:
		if d.Agent != "a" {
			t.Errorf("unexpected decision: %+v", d)
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber did not receive the decision")
	}
	cancel()
	// after cancel, channel is closed
	if _, ok := <-ch; ok {
		t.Error("channel should be closed after cancel")
	}
}

func TestSubscribeDropsOnFullBuffer(t *testing.T) {
	l := NewLog(100)
	ch, cancel := l.Subscribe(1)
	defer cancel()
	// Record more than the buffer without draining — must not block the recorder.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			l.Record(New("a", "h", "act", "why"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Record blocked on a full subscriber (should drop)")
	}
	_ = ch
}
