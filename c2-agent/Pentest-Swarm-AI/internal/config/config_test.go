package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDatabaseDSN(t *testing.T) {
	d := DatabaseConfig{User: "u", Password: "p", Host: "db", Port: 5432, Name: "swarm", SSLMode: "require"}
	want := "postgres://u:p@db:5432/swarm?sslmode=require"
	if got := d.DSN(); got != want {
		t.Errorf("DSN() = %q, want %q", got, want)
	}
}

func TestRedisAddr(t *testing.T) {
	if got := (RedisConfig{Host: "cache", Port: 6379}).Addr(); got != "cache:6379" {
		t.Errorf("Addr() = %q, want cache:6379", got)
	}
}

func TestLoadAppliesFileAndForcesScopeEnforcement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	// Deliberately try to DISABLE strict scope enforcement in the file — Load
	// must override it back to true (hard-coded safety constraint).
	yaml := "server:\n  port: 9999\nscope:\n  enforce_strict: false\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 9999 {
		t.Errorf("file value not applied: Server.Port = %d, want 9999", cfg.Server.Port)
	}
	if !cfg.Scope.EnforceStrict {
		t.Error("Load must force Scope.EnforceStrict=true even when the file sets it false")
	}
}

func TestLoadDefaultsWhenFileMinimal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Unset keys fall back to defaults.
	if cfg.Server.Port != 8080 {
		t.Errorf("default Server.Port = %d, want 8080", cfg.Server.Port)
	}
	if cfg.Database.Host != "localhost" {
		t.Errorf("default Database.Host = %q, want localhost", cfg.Database.Host)
	}
}

func TestLoadFromPathMissingErrors(t *testing.T) {
	if _, err := LoadFromPath(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Error("LoadFromPath on a missing file should error")
	}
}
