// Package audit writes a structured, append-only audit trail of everything a
// campaign does — one JSONL file per run (<output>/audit.jsonl). Every agent
// action streamed through the event bus (tool calls, findings, chain steps,
// decisions, errors, milestones) is recorded with a timestamp, plus a header
// with the target, scope, operator and authorization receipt.
//
// This is the OSS base of enterprise traceability (TRACE-1). The commercial
// tier hardens it (hash-chained/signed, SIEM export, per-operator RBAC — see
// COMMERCIAL_UPGRADES.md / TRACE-2).
package audit

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"sync"
	"time"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// Log is an append-only audit sink for one campaign.
type Log struct {
	mu sync.Mutex
	f  *os.File
}

// record is one audit line.
type record struct {
	Kind   string          `json:"kind"`             // "meta" | "event"
	At     time.Time       `json:"at"`               // UTC
	Target string          `json:"target,omitempty"` // meta
	Scope  string          `json:"scope,omitempty"`  // meta
	Op     string          `json:"operator,omitempty"`
	Type   string          `json:"type,omitempty"`  // event type
	Agent  string          `json:"agent,omitempty"` // event agent
	Detail string          `json:"detail,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// Open creates <dir>/audit.jsonl and writes the opening meta record. A nil Log
// (e.g. dir unwritable) is safe to call Record/Close on — they no-op — so
// auditing never breaks a run.
func Open(dir, target, scope, objective string) (*Log, error) {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{f: f}
	op := ""
	if u, e := user.Current(); e == nil {
		op = u.Username
	}
	l.write(record{Kind: "meta", At: time.Now().UTC(), Target: target, Scope: scope, Op: op, Detail: objective})
	return l, nil
}

// Record appends one campaign event to the trail. Safe on a nil Log.
func (l *Log) Record(ev pipeline.CampaignEvent) {
	if l == nil {
		return
	}
	l.write(record{
		Kind:   "event",
		At:     time.Now().UTC(),
		Type:   string(ev.EventType),
		Agent:  ev.AgentName,
		Detail: ev.Detail,
		Data:   json.RawMessage(ev.Data),
	})
}

// Close closes the file. Safe on a nil Log.
func (l *Log) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

func (l *Log) write(r record) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	_, _ = l.f.Write(append(b, '\n'))
}
