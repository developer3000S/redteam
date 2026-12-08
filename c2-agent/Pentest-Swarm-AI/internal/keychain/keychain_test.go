package keychain

import (
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestSetGetRoundTrip(t *testing.T) {
	keyring.MockInit() // in-memory store; no real OS keychain touched
	if err := Set(KeyClaudeAPI, "sk-secret"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := Get(KeyClaudeAPI)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != "sk-secret" {
		t.Errorf("Get = %q, want sk-secret", got)
	}
}

func TestGetMissingReturnsErrNotFound(t *testing.T) {
	keyring.MockInit()
	_, err := Get("never.set")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("missing key should return ErrNotFound, got %v", err)
	}
}

func TestSetOverwrites(t *testing.T) {
	keyring.MockInit()
	_ = Set(KeyHackerOneToken, "old")
	_ = Set(KeyHackerOneToken, "new")
	if got, _ := Get(KeyHackerOneToken); got != "new" {
		t.Errorf("Set should overwrite, got %q", got)
	}
}

func TestDeleteIsIdempotent(t *testing.T) {
	keyring.MockInit()
	// Deleting a missing entry is not an error.
	if err := Delete("absent"); err != nil {
		t.Errorf("Delete of a missing entry should be nil, got %v", err)
	}
	_ = Set(KeyBugcrowdToken, "tok")
	if err := Delete(KeyBugcrowdToken); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := Get(KeyBugcrowdToken); !errors.Is(err, ErrNotFound) {
		t.Error("entry should be gone after Delete")
	}
}
