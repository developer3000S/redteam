package asm

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func surface(subs []string, host string, ports []int, endpoints []string, tech map[string]string) *pipeline.AttackSurface {
	s := &pipeline.AttackSurface{Technologies: tech}
	for _, d := range subs {
		s.Subdomains = append(s.Subdomains, pipeline.SubdomainRecord{Domain: d})
	}
	if host != "" {
		s.Hosts = append(s.Hosts, pipeline.HostRecord{IP: host, OpenPorts: ports})
	}
	for _, e := range endpoints {
		s.Endpoints = append(s.Endpoints, pipeline.EndpointRecord{URL: e})
	}
	return s
}

func TestDiffDetectsNewAndRemoved(t *testing.T) {
	prev := surface([]string{"a.example"}, "10.0.0.1", []int{80}, []string{"/old"}, map[string]string{"nginx": "1.24"})
	curr := surface([]string{"a.example", "b.example"}, "10.0.0.1", []int{80, 443}, []string{"/old", "/new"}, map[string]string{"nginx": "1.25"})

	d := Diff(prev, curr)
	if len(d.NewSubdomains) != 1 || d.NewSubdomains[0] != "b.example" {
		t.Errorf("new subdomains = %v, want [b.example]", d.NewSubdomains)
	}
	if got := d.NewPorts["10.0.0.1"]; len(got) != 1 || got[0] != 443 {
		t.Errorf("new ports = %v, want [443]", got)
	}
	if len(d.NewEndpoints) != 1 || d.NewEndpoints[0] != "/new" {
		t.Errorf("new endpoints = %v, want [/new]", d.NewEndpoints)
	}
	if v, ok := d.ChangedTechnologies["nginx"]; !ok || v != [2]string{"1.24", "1.25"} {
		t.Errorf("changed tech = %v, want nginx 1.24->1.25", d.ChangedTechnologies)
	}
}

func TestDiffDetectsClosedPortsAndRemovedSubs(t *testing.T) {
	prev := surface([]string{"a.example", "gone.example"}, "10.0.0.1", []int{80, 22}, nil, nil)
	curr := surface([]string{"a.example"}, "10.0.0.1", []int{80}, nil, nil)

	d := Diff(prev, curr)
	if len(d.RemovedSubdomains) != 1 || d.RemovedSubdomains[0] != "gone.example" {
		t.Errorf("removed subdomains = %v", d.RemovedSubdomains)
	}
	if got := d.ClosedPorts["10.0.0.1"]; len(got) != 1 || got[0] != 22 {
		t.Errorf("closed ports = %v, want [22]", got)
	}
}

func TestIsSignificant(t *testing.T) {
	if (&AssetDiff{}).IsSignificant() {
		t.Error("an empty diff is not significant")
	}
	if !(&AssetDiff{NewSubdomains: []string{"x"}}).IsSignificant() {
		t.Error("a new subdomain is significant")
	}
	if !(&AssetDiff{NewEndpoints: []string{"/x"}}).IsSignificant() {
		t.Error("a new endpoint is significant")
	}
	// A removal alone is NOT significant (nothing new to scan).
	if (&AssetDiff{RemovedSubdomains: []string{"x"}}).IsSignificant() {
		t.Error("only removals should not be significant")
	}
}

func TestSnapshotStoreLatestAndHistory(t *testing.T) {
	store := NewSnapshotStore()
	id := uuid.New()
	if store.GetLatest(id) != nil {
		t.Error("empty store should return nil latest")
	}
	s1 := surface([]string{"a"}, "", nil, nil, nil)
	s2 := surface([]string{"a", "b"}, "", nil, nil, nil)
	store.Save(id, s1)
	store.Save(id, s2)

	if store.GetLatest(id) != s2 {
		t.Error("GetLatest should return the most recent snapshot")
	}
	hist := store.GetHistory(id, 10)
	if len(hist) != 2 || hist[0] != s1 || hist[1] != s2 {
		t.Errorf("history order wrong: %v", hist)
	}
	if got := store.GetHistory(id, 1); len(got) != 1 || got[0] != s2 {
		t.Errorf("limited history should return the newest 1, got %v", got)
	}
}

func TestTriggerEngineRateLimits(t *testing.T) {
	calls := 0
	eng := NewTriggerEngine(2, func(uuid.UUID, string, *AssetDiff) error {
		calls++
		return nil
	})
	id := uuid.New()
	sig := &AssetDiff{NewSubdomains: []string{"x"}}

	for i := 0; i < 5; i++ {
		if err := eng.OnAssetChange(id, "t", sig); err != nil {
			t.Fatalf("OnAssetChange: %v", err)
		}
	}
	if calls != 2 {
		t.Errorf("expected 2 triggers under maxPerDay=2, got %d", calls)
	}
}

func TestTriggerEngineIgnoresInsignificant(t *testing.T) {
	calls := 0
	eng := NewTriggerEngine(5, func(uuid.UUID, string, *AssetDiff) error { calls++; return nil })
	// Only a removal — not significant → no trigger.
	if err := eng.OnAssetChange(uuid.New(), "t", &AssetDiff{RemovedSubdomains: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("insignificant diff should not trigger, got %d calls", calls)
	}
}
