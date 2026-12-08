package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestAuditTrail(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, "https://app.example.com", "app.example.com", "find bugs")
	if err != nil {
		t.Fatal(err)
	}
	l.Record(pipeline.CampaignEvent{EventType: pipeline.EventToolCall, AgentName: "recon", Detail: "nmap -sV"})
	l.Record(pipeline.CampaignEvent{EventType: pipeline.EventFindingDiscovered, AgentName: "exploit", Detail: "BOLA"})
	l.Close()

	f, err := os.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var lines []record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", sc.Text(), err)
		}
		lines = append(lines, r)
	}
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want 3 (meta + 2 events)", len(lines))
	}
	if lines[0].Kind != "meta" || lines[0].Target != "https://app.example.com" || lines[0].Scope != "app.example.com" {
		t.Errorf("bad meta: %+v", lines[0])
	}
	if lines[1].Type != "tool_call" || lines[1].Agent != "recon" {
		t.Errorf("bad event: %+v", lines[1])
	}
	if !strings.Contains(lines[2].Detail, "BOLA") {
		t.Errorf("missing finding: %+v", lines[2])
	}
}

// A nil Log is safe (auditing never breaks a run).
func TestNilLogSafe(t *testing.T) {
	var l *Log
	l.Record(pipeline.CampaignEvent{EventType: pipeline.EventToolCall})
	l.Close()
}
