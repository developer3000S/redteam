package llm

import (
	"encoding/json"
	"testing"
)

// TestOllamaBuildRequest_ToolMapping guards the direct Tool -> ollamaToolFunction
// conversion in buildRequest: every configured tool must be carried into the
// wire request with its name, description, and raw JSON-schema parameters
// intact and wrapped as a "function" tool. A drift in field order between the
// two structs (which the conversion relies on) would surface here.
func TestOllamaBuildRequest_ToolMapping(t *testing.T) {
	p := NewOllamaProvider(OllamaProviderConfig{
		Model:    "qwen2.5:7b",
		Endpoint: "http://localhost:11434",
	})

	tests := []struct {
		name  string
		tools []Tool
	}{
		{
			name:  "no tools yields no wire tools",
			tools: nil,
		},
		{
			name: "single tool maps every field",
			tools: []Tool{{
				Name:        "run_nmap",
				Description: "port scan a host",
				Parameters:  json.RawMessage(`{"type":"object"}`),
			}},
		},
		{
			name: "multiple tools preserve order",
			tools: []Tool{
				{Name: "a", Description: "first", Parameters: json.RawMessage(`{"type":"object","x":1}`)},
				{Name: "b", Description: "second", Parameters: json.RawMessage(`{"type":"object","x":2}`)},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := p.buildRequest(CompletionRequest{
				Messages: []Message{{Role: "user", Content: "hi"}},
				Tools:    tc.tools,
			}, false)

			if len(got.Tools) != len(tc.tools) {
				t.Fatalf("got %d wire tools, want %d", len(got.Tools), len(tc.tools))
			}
			for i, want := range tc.tools {
				g := got.Tools[i]
				if g.Type != "function" {
					t.Errorf("tool[%d].Type = %q, want %q", i, g.Type, "function")
				}
				if g.Function.Name != want.Name {
					t.Errorf("tool[%d].Name = %q, want %q", i, g.Function.Name, want.Name)
				}
				if g.Function.Description != want.Description {
					t.Errorf("tool[%d].Description = %q, want %q", i, g.Function.Description, want.Description)
				}
				if string(g.Function.Parameters) != string(want.Parameters) {
					t.Errorf("tool[%d].Parameters = %s, want %s", i, g.Function.Parameters, want.Parameters)
				}
			}
		})
	}
}
