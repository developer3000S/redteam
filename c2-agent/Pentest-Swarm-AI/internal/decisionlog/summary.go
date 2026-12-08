package decisionlog

import (
	"sort"

	"github.com/google/uuid"
)

// Summary rolls the log up for the explainability view (UI-3.2): how many
// decisions each agent made and the total token spend.
type Summary struct {
	Total       int            `json:"total"`
	ByAgent     map[string]int `json:"by_agent"`
	TotalTokens int            `json:"total_tokens"`
}

// Summarize rolls up a slice of decisions.
func Summarize(decisions []Decision) Summary {
	s := Summary{ByAgent: map[string]int{}}
	for _, d := range decisions {
		s.Total++
		if d.Agent != "" {
			s.ByAgent[d.Agent]++
		}
		s.TotalTokens += d.TokensUsed
	}
	return s
}

// Summary rolls up everything currently retained in the log.
func (l *Log) Summary() Summary { return Summarize(l.Recent(0)) }

// Agents returns the distinct agent names seen in the log, sorted.
func (l *Log) Agents() []string {
	seen := map[string]bool{}
	for _, d := range l.Recent(0) {
		if d.Agent != "" {
			seen[d.Agent] = true
		}
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// ByAgent returns the retained decisions for one agent, newest first.
func (l *Log) ByAgent(agent string) []Decision {
	var out []Decision
	for _, d := range l.Recent(0) {
		if d.Agent == agent {
			out = append(out, d)
		}
	}
	return out
}

// ByCampaign returns the retained decisions for one campaign, newest first.
func (l *Log) ByCampaign(id uuid.UUID) []Decision {
	var out []Decision
	for _, d := range l.Recent(0) {
		if d.CampaignID == id {
			out = append(out, d)
		}
	}
	return out
}
