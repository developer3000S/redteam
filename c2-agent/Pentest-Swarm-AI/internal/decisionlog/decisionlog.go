// Package decisionlog models the swarm's structured decision log — the
// {hypothesis, action, why, result} record each agent emits as it reasons
// (UI-1.5). It is the data behind the swarm-explainability view (UI-3.2), the
// biggest gap competitors leave open: not just "what was found" but "why the
// swarm tried what it tried". Pure, concurrency-safe, no engine dependencies.
package decisionlog

import (
	"sync"
	"time"

	"github.com/google/uuid"
)

// Decision is one agent's reasoning step.
type Decision struct {
	ID         uuid.UUID `json:"id"`
	CampaignID uuid.UUID `json:"campaign_id,omitempty"`
	Time       time.Time `json:"time"`
	Agent      string    `json:"agent"`            // which swarm agent
	Hypothesis string    `json:"hypothesis"`       // what it believed
	Action     string    `json:"action"`           // what it did about it
	Why        string    `json:"why,omitempty"`    // the rationale
	Result     string    `json:"result,omitempty"` // what happened
	TokensUsed int       `json:"tokens_used,omitempty"`
}

// New builds a timestamped Decision with a fresh id.
func New(agent, hypothesis, action, why string) Decision {
	return Decision{
		ID:         uuid.New(),
		Time:       time.Now().UTC(),
		Agent:      agent,
		Hypothesis: hypothesis,
		Action:     action,
		Why:        why,
	}
}

// WithResult returns a copy of the decision annotated with its outcome.
func (d Decision) WithResult(result string) Decision {
	d.Result = result
	return d
}

// Log is a bounded, concurrency-safe record of decisions with fan-out to live
// subscribers — so the dashboard can both backfill (Recent) and stream
// (Subscribe) the swarm's reasoning.
type Log struct {
	mu          sync.RWMutex
	ring        []Decision
	max         int
	subscribers map[int]chan Decision
	nextSub     int
}

// NewLog returns a log that keeps the most recent `capacity` decisions
// (<=0 → 500).
func NewLog(capacity int) *Log {
	if capacity <= 0 {
		capacity = 500
	}
	return &Log{max: capacity, subscribers: map[int]chan Decision{}}
}

// Record appends a decision, evicting the oldest past capacity, and fans it out
// to subscribers (non-blocking: a full subscriber channel drops the event
// rather than stalling the recorder).
func (l *Log) Record(d Decision) {
	l.mu.Lock()
	l.ring = append(l.ring, d)
	if len(l.ring) > l.max {
		l.ring = l.ring[len(l.ring)-l.max:]
	}
	subs := make([]chan Decision, 0, len(l.subscribers))
	for _, ch := range l.subscribers {
		subs = append(subs, ch)
	}
	l.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- d:
		default:
		}
	}
}

// Recent returns up to n most-recent decisions, newest first (n<=0 → all).
func (l *Log) Recent(n int) []Decision {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if n <= 0 || n > len(l.ring) {
		n = len(l.ring)
	}
	out := make([]Decision, n)
	for i := 0; i < n; i++ {
		out[i] = l.ring[len(l.ring)-1-i]
	}
	return out
}

// Len reports how many decisions are currently retained.
func (l *Log) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.ring)
}

// Subscribe returns a channel of future decisions and an unsubscribe func. The
// buffer bounds how far a slow consumer can fall behind before events drop.
func (l *Log) Subscribe(buffer int) (events <-chan Decision, unsubscribe func()) {
	if buffer <= 0 {
		buffer = 64
	}
	l.mu.Lock()
	id := l.nextSub
	l.nextSub++
	ch := make(chan Decision, buffer)
	l.subscribers[id] = ch
	l.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.subscribers, id)
			close(ch)
			l.mu.Unlock()
		})
	}
	return ch, cancel
}
