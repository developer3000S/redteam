package suite

import (
	"testing"

	contracts "github.com/Armur-Ai/armur-contracts"
)

func sampleBundle() contracts.DiscoveryBundle {
	return contracts.DiscoveryBundle{
		BundleID:   "b-1",
		Collectors: []contracts.CollectorRun{{Name: "httpx-import", Ran: true}},
		Components: []contracts.ComponentObservation{
			{Kind: "endpoint", Value: "https://a.example/api"},
			{Kind: "endpoint", Value: "https://a.example/api"}, // dup
			{Kind: "service", Value: "10.0.0.5:443/https"},
			{Kind: "technology", Value: "nginx"},
		},
		Limits: []string{"no auth discovery"},
	}
}

func TestDiscoveryBundleToPack(t *testing.T) {
	p := DiscoveryBundleToPack(sampleBundle())
	if len(p.Endpoints) != 2 { // deduped endpoint + the service
		t.Fatalf("endpoints = %v", p.Endpoints)
	}
	if len(p.Findings) != 0 {
		t.Fatal("discovery must not produce findings (claims are not confirmed findings)")
	}
	if p.Brief == "" || p.Sources[0] != "httpx-import" {
		t.Fatalf("brief/sources wrong: %q %v", p.Brief, p.Sources)
	}
}

func TestEnvelopeToPackRejectsWrongKind(t *testing.T) {
	env, _ := contracts.NewEnvelope(contracts.NSHayagriva, contracts.Producer{Product: "hayagriva"}, "CodeAnalysisBundle", struct{}{})
	if _, err := EnvelopeToPack(env); err == nil {
		t.Fatal("expected error for non-DiscoveryBundle envelope")
	}
}

func TestEnvelopeToPackRoundTrip(t *testing.T) {
	env, err := contracts.NewEnvelope(contracts.NSHayagriva, contracts.Producer{Product: "hayagriva"}, "DiscoveryBundle", sampleBundle())
	if err != nil {
		t.Fatal(err)
	}
	p, err := EnvelopeToPack(env)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Endpoints) != 2 {
		t.Fatalf("endpoints = %v", p.Endpoints)
	}
}

func TestEnvelopeToPackRejectsMalformedBundle(t *testing.T) {
	bad := contracts.DiscoveryBundle{
		BundleID: "b-bad",
		Components: []contracts.ComponentObservation{
			{Kind: "endpoint", Value: ""}, // empty value — structurally invalid
		},
	}
	env, _ := contracts.NewEnvelope(contracts.NSHayagriva, contracts.Producer{Product: "hayagriva"}, "DiscoveryBundle", bad)
	if _, err := EnvelopeToPack(env); err == nil {
		t.Fatal("a malformed bundle (empty component value) must be rejected, not seeded")
	}
}

func TestMergePacks(t *testing.T) {
	a := DiscoveryBundleToPack(sampleBundle())
	b := DiscoveryBundleToPack(sampleBundle()) // same endpoints -> deduped
	merged := MergePacks(a, b)
	// endpoints deduped across the two identical packs
	seen := map[string]bool{}
	for _, e := range merged.Endpoints {
		if seen[e] {
			t.Fatalf("merge left duplicate endpoint %q", e)
		}
		seen[e] = true
	}
	if len(merged.Sources) == 0 {
		t.Fatal("merge should keep sources")
	}
	// nil handling
	if MergePacks(nil, a) != a || MergePacks(a, nil) != a {
		t.Fatal("nil operands should pass through")
	}
}
