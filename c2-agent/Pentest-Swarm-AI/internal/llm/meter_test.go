package llm

import (
	"context"
	"testing"
)

// TestMeter_RecordSnapshot verifies that Record accumulates every token
// bucket and that Snapshot returns the running total alongside the cost
// the backing pricing table computes for that total. Cost is asserted
// against the meter's own Pricing so the test stays robust to changes in
// the pricing numbers.
func TestMeter_RecordSnapshot(t *testing.T) {
	tests := []struct {
		name    string
		records []Usage
		want    Usage
	}{
		{
			name:    "no records yields zero usage",
			records: nil,
			want:    Usage{},
		},
		{
			name:    "single record is reported verbatim",
			records: []Usage{{InputTokens: 100, OutputTokens: 40}},
			want:    Usage{InputTokens: 100, OutputTokens: 40},
		},
		{
			name: "multiple records accumulate per bucket",
			records: []Usage{
				{InputTokens: 100, OutputTokens: 40, CacheCreationInputTokens: 10, CacheReadInputTokens: 5},
				{InputTokens: 20, OutputTokens: 7, CacheCreationInputTokens: 1, CacheReadInputTokens: 3},
			},
			want: Usage{InputTokens: 120, OutputTokens: 47, CacheCreationInputTokens: 11, CacheReadInputTokens: 8},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewMeter("claude-opus-4")
			for _, u := range tc.records {
				m.Record(u)
			}

			usage, costUSD := m.Snapshot()
			if usage != tc.want {
				t.Errorf("usage = %+v, want %+v", usage, tc.want)
			}

			wantCost := m.Pricing().CostUSD(tc.want)
			if costUSD != wantCost {
				t.Errorf("costUSD = %v, want %v", costUSD, wantCost)
			}
			// Snapshot must not mutate the running total.
			if usage2, _ := m.Snapshot(); usage2 != tc.want {
				t.Errorf("second snapshot = %+v, want %+v (Snapshot mutated state)", usage2, tc.want)
			}
		})
	}
}

// fakeProvider is a deterministic Provider stub for exercising the metered
// decorator without any network access.
type fakeProvider struct {
	resp *CompletionResponse
	err  error
}

func (f *fakeProvider) Complete(context.Context, CompletionRequest) (*CompletionResponse, error) {
	return f.resp, f.err
}
func (f *fakeProvider) Stream(context.Context, CompletionRequest) (<-chan StreamChunk, error) {
	ch := make(chan StreamChunk)
	close(ch)
	return ch, f.err
}
func (f *fakeProvider) HealthCheck(context.Context) error { return nil }
func (f *fakeProvider) ModelName() string                 { return "fake" }
func (f *fakeProvider) ContextWindow() int                { return 0 }
func (f *fakeProvider) SupportsToolUse() bool             { return false }

// TestMeter_WrapRecordsUsage checks the metered decorator adds each
// Complete response's usage to the meter, and tolerates a nil response on
// the error path without panicking or recording anything.
func TestMeter_WrapRecordsUsage(t *testing.T) {
	t.Run("successful completion is recorded", func(t *testing.T) {
		m := NewMeter("claude-opus-4")
		p := m.Wrap(&fakeProvider{resp: &CompletionResponse{Usage: Usage{InputTokens: 11, OutputTokens: 22}}})

		if _, err := p.Complete(context.Background(), CompletionRequest{}); err != nil {
			t.Fatalf("Complete returned error: %v", err)
		}
		if usage, _ := m.Snapshot(); usage.InputTokens != 11 || usage.OutputTokens != 22 {
			t.Errorf("usage = %+v, want InputTokens=11 OutputTokens=22", usage)
		}
	})

	t.Run("nil response on error path records nothing", func(t *testing.T) {
		m := NewMeter("claude-opus-4")
		p := m.Wrap(&fakeProvider{resp: nil, err: context.Canceled})

		if _, err := p.Complete(context.Background(), CompletionRequest{}); err == nil {
			t.Fatal("expected error from Complete")
		}
		if usage, _ := m.Snapshot(); usage != (Usage{}) {
			t.Errorf("usage = %+v, want zero value", usage)
		}
	})
}
