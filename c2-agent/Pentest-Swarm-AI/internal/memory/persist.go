package memory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// maxPersisted bounds the on-disk store so it can't grow without limit; the
// oldest entries are dropped first.
const maxPersisted = 5000

// DefaultPath is the on-disk location of the cross-campaign memory store
// (~/.pentestswarm/memory.json). Empty when the home dir can't be resolved.
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".pentestswarm", "memory.json")
}

// Load replaces the store's entries with those persisted at path. A missing
// file is not an error — it just means an empty store (first run).
func (m *MemoryStore) Load(path string) error {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var entries []MemoryEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return err
	}
	m.mu.Lock()
	m.entries = entries
	m.mu.Unlock()
	return nil
}

// Persist writes the store to path (creating the directory), capped to
// maxPersisted entries (oldest dropped). This is what makes learning survive
// across campaigns.
func (m *MemoryStore) Persist(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	m.mu.RLock()
	entries := make([]MemoryEntry, len(m.entries))
	copy(entries, m.entries)
	m.mu.RUnlock()
	if len(entries) > maxPersisted {
		entries = entries[len(entries)-maxPersisted:]
	}
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Remember stores a pattern, deduplicating on (Category, Pattern): a repeat bumps
// the existing entry's UsageCount + LastUsed (and keeps the higher confidence)
// instead of appending a duplicate — so a strategy that works across many runs
// accrues weight rather than noise.
func (m *MemoryStore) Remember(entry MemoryEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for i := range m.entries {
		if m.entries[i].Category == entry.Category && m.entries[i].Pattern == entry.Pattern {
			m.entries[i].UsageCount++
			m.entries[i].LastUsed = now
			if entry.Confidence > m.entries[i].Confidence {
				m.entries[i].Confidence = entry.Confidence
			}
			return
		}
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = now
	}
	entry.LastUsed = now
	if entry.UsageCount == 0 {
		entry.UsageCount = 1
	}
	m.entries = append(m.entries, entry)
}
