package decisionlog

import "testing"

func TestSummarize(t *testing.T) {
	ds := []Decision{
		{Agent: "recon", TokensUsed: 100},
		{Agent: "recon", TokensUsed: 50},
		{Agent: "exploit", TokensUsed: 200},
	}
	s := Summarize(ds)
	if s.Total != 3 || s.ByAgent["recon"] != 2 || s.ByAgent["exploit"] != 1 || s.TotalTokens != 350 {
		t.Fatalf("bad summary: %+v", s)
	}
}

func TestLogSummaryAgentsByAgent(t *testing.T) {
	l := NewLog(20)
	l.Record(Decision{Agent: "recon"})
	l.Record(Decision{Agent: "exploit"})
	l.Record(Decision{Agent: "recon"})
	if s := l.Summary(); s.Total != 3 || s.ByAgent["recon"] != 2 {
		t.Fatalf("log summary wrong: %+v", s)
	}
	if got := l.Agents(); len(got) != 2 || got[0] != "exploit" || got[1] != "recon" {
		t.Fatalf("Agents() wrong (sorted): %v", got)
	}
	if got := l.ByAgent("recon"); len(got) != 2 {
		t.Fatalf("ByAgent(recon) wrong: %d", len(got))
	}
}
