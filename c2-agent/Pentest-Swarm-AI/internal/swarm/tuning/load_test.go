package tuning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/swarm/blackboard"
)

func TestParse_ValidYAML(t *testing.T) {
	const yaml = `
types:
  SUBDOMAIN:
    base: 0.8
    half_life_sec: 7200
default:
  base: 0.3
  half_life_sec: 600
`
	s, err := parse(strings.NewReader(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// bias must default to 1.0 so Lookup does not zero out Base.
	base, half := s.Lookup(blackboard.FindingType("SUBDOMAIN"))
	if base != 0.8 || half != 7200 {
		t.Errorf("known type Lookup = (%v, %v), want (0.8, 7200)", base, half)
	}
	dbase, dhalf := s.Lookup(blackboard.FindingType("UNKNOWN"))
	if dbase != 0.3 || dhalf != 600 {
		t.Errorf("unknown type Lookup = (%v, %v), want default (0.3, 600)", dbase, dhalf)
	}
}

func TestParse_InvalidYAML(t *testing.T) {
	if _, err := parse(strings.NewReader("types: [not-a-map")); err == nil {
		t.Fatal("expected error for malformed YAML, got nil")
	}
}

func TestLoad_EmptyPathReturnsDefault(t *testing.T) {
	s, err := Load("")
	if err != nil {
		t.Fatalf("Load(\"\"): %v", err)
	}
	if s == nil || len(s.Types) == 0 {
		t.Fatal("empty path should return the embedded default settings")
	}
}

func TestLoad_MissingFileReturnsDefault(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if s == nil || len(s.Types) == 0 {
		t.Fatal("missing file should fall back to default settings")
	}
}

func TestLoad_ReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pheromones.yaml")
	const yaml = "types:\n  PORT_OPEN:\n    base: 0.55\n    half_life_sec: 1234\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	base, half := s.Lookup(blackboard.FindingType("PORT_OPEN"))
	if base != 0.55 || half != 1234 {
		t.Errorf("Lookup = (%v, %v), want (0.55, 1234)", base, half)
	}
}

func TestLoad_InvalidFileErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte("types: [oops"), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected parse error for malformed file, got nil")
	}
}
