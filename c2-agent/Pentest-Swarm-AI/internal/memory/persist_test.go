package memory

import (
	"path/filepath"
	"testing"
)

func TestPersistLoadRoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "memory.json")

	s := NewMemoryStore()
	s.Remember(MemoryEntry{Category: "attack_chain", Pattern: "app.example.com :: bola", Confidence: 0.7})
	s.Remember(MemoryEntry{Category: "attack_chain", Pattern: "app.example.com :: bola", Confidence: 0.9}) // dup → bump
	s.Remember(MemoryEntry{Category: "tech_stack", Pattern: "app.example.com :: nginx", Confidence: 0.5})
	if s.Count() != 2 {
		t.Fatalf("dedup failed: count=%d, want 2", s.Count())
	}
	if err := s.Persist(path); err != nil {
		t.Fatal(err)
	}

	// New store loads what was persisted — survival across "campaigns".
	s2 := NewMemoryStore()
	if err := s2.Load(path); err != nil {
		t.Fatal(err)
	}
	if s2.Count() != 2 {
		t.Fatalf("loaded count=%d, want 2", s2.Count())
	}
	rel := s2.RecallRelevant([]string{"app.example.com"})
	if len(rel) != 2 {
		t.Fatalf("recall=%d, want 2", len(rel))
	}
	// The duplicated bola entry should show usage 2 and the higher confidence.
	var bola *MemoryEntry
	for i := range rel {
		if rel[i].Pattern == "app.example.com :: bola" {
			bola = &rel[i]
		}
	}
	if bola == nil || bola.UsageCount != 2 || bola.Confidence != 0.9 {
		t.Fatalf("bola entry wrong: %+v", bola)
	}
}

func TestLoadMissingFileIsEmpty(t *testing.T) {
	s := NewMemoryStore()
	if err := s.Load(filepath.Join(t.TempDir(), "nope.json")); err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if s.Count() != 0 {
		t.Fatal("expected empty store")
	}
}
