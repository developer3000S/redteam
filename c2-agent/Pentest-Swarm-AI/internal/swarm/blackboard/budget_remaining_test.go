package blackboard

import "testing"

func TestBudgetRemaining(t *testing.T) {
	cases := []struct {
		name       string
		b          Budget
		wantHours  float64
		wantTokens int64
	}{
		{
			name:       "headroom on both dimensions",
			b:          Budget{MaxAgentHours: 10, AgentHoursUsed: 3, MaxTokens: 1000, TokensUsed: 250},
			wantHours:  7,
			wantTokens: 750,
		},
		{
			name:       "fully spent",
			b:          Budget{MaxAgentHours: 5, AgentHoursUsed: 5, MaxTokens: 100, TokensUsed: 100},
			wantHours:  0,
			wantTokens: 0,
		},
		{
			name:       "overspent goes negative",
			b:          Budget{MaxAgentHours: 2, AgentHoursUsed: 3, MaxTokens: 100, TokensUsed: 150},
			wantHours:  -1,
			wantTokens: -50,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hours, tokens := c.b.Remaining()
			if hours != c.wantHours {
				t.Errorf("hours = %v, want %v", hours, c.wantHours)
			}
			if tokens != c.wantTokens {
				t.Errorf("tokens = %v, want %v", tokens, c.wantTokens)
			}
		})
	}
}
