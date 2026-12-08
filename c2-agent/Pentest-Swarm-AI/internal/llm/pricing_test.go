package llm

import "testing"

func TestPricingFor_KnownAndUnknown(t *testing.T) {
	// Haiku 4.5 lists at $1/$5 per MTok (cache read $0.10).
	if h := PricingFor("claude-haiku-4-5-20251001"); h.OutputPerMillion != 5.0 || h.InputPerMillion != 1.0 {
		t.Fatalf("haiku should be $1/$5, got $%g/$%g", h.InputPerMillion, h.OutputPerMillion)
	}
	// Opus 4.6/4.7 list at $5/$25 per MTok (cache read $0.50), not the old
	// Opus-4.1 $15/$75 rate.
	for _, m := range []string{"claude-opus-4-6", "claude-opus-4-7"} {
		if o := PricingFor(m); o.InputPerMillion != 5.0 || o.OutputPerMillion != 25.0 || o.CachedInputPerMillion != 0.50 {
			t.Fatalf("%s should be $5/$25 (cache $0.50), got $%g/$%g (cache $%g)",
				m, o.InputPerMillion, o.OutputPerMillion, o.CachedInputPerMillion)
		}
	}
	if PricingFor("unknown-model").OutputPerMillion != 15.0 {
		t.Fatal("unknown model should default to sonnet ($15 output)")
	}
}

func TestCostUSD_BreaksDownByToken(t *testing.T) {
	p := PricingFor("claude-sonnet-4-6")
	u := Usage{
		InputTokens:              100_000,
		CacheCreationInputTokens: 10_000,
		CacheReadInputTokens:     50_000,
		OutputTokens:             20_000,
	}
	got := p.CostUSD(u)
	// Expected: (110_000 * 3 + 50_000 * 0.30 + 20_000 * 15) / 1e6
	//         = (330_000 + 15_000 + 300_000) / 1e6 = 0.645
	if got < 0.64 || got > 0.65 {
		t.Fatalf("cost breakdown off: got %.4f, want ~0.645", got)
	}
}

func TestEstimate_Buckets(t *testing.T) {
	p := PricingFor("claude-sonnet-4-6")
	small, _ := p.EstimateUSD("small")
	_, largeHi := p.EstimateUSD("large")
	if small <= 0 || largeHi <= small {
		t.Fatalf("expected small=%.4f < large-hi=%.4f", small, largeHi)
	}
}

func TestUsage_CacheHitRate(t *testing.T) {
	u := Usage{InputTokens: 100, CacheReadInputTokens: 900}
	if r := u.CacheHitRate(); r < 0.89 || r > 0.91 {
		t.Fatalf("cache hit rate: want ~0.9, got %f", r)
	}
}
