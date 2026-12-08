package errors

import (
	stderrors "errors"
	"fmt"
	"strings"
	"testing"
)

func TestScopeViolationErrorUnwrapsToSentinel(t *testing.T) {
	e := &ScopeViolationError{Target: "evil.com", Scope: "example.com", Detail: "not listed"}
	if !Is(e, ErrScopeViolation) {
		t.Error("ScopeViolationError should unwrap to ErrScopeViolation")
	}
	for _, want := range []string{"evil.com", "example.com", "not listed"} {
		if !strings.Contains(e.Error(), want) {
			t.Errorf("error message missing %q: %s", want, e.Error())
		}
	}
	// errors.As recovers the concrete type (used by callers for triage).
	var se *ScopeViolationError
	if !As(fmt.Errorf("wrapped: %w", e), &se) || se.Target != "evil.com" {
		t.Error("As should recover the *ScopeViolationError through a wrap")
	}
}

func TestWrapToolErrorPreservesCause(t *testing.T) {
	cause := stderrors.New("exit status 1")
	e := WrapToolError("nuclei", cause)
	if !Is(e, cause) {
		t.Error("ToolError should unwrap to its cause")
	}
	if !strings.Contains(e.Error(), "nuclei") || !strings.Contains(e.Error(), "exit status 1") {
		t.Errorf("tool error message wrong: %s", e.Error())
	}
	var te *ToolError
	if !As(e, &te) || te.Tool != "nuclei" {
		t.Error("As should recover the *ToolError")
	}
}

func TestAgentErrorPhaseFormatting(t *testing.T) {
	cause := stderrors.New("boom")
	noPhase := WrapAgentError("recon", cause)
	withPhase := WrapAgentPhaseError("exploit", "chaining", cause)

	if strings.Contains(noPhase.Error(), "during") {
		t.Errorf("no-phase agent error should omit 'during': %s", noPhase.Error())
	}
	if !strings.Contains(withPhase.Error(), "during chaining") {
		t.Errorf("phase agent error should include the phase: %s", withPhase.Error())
	}
	if !Is(noPhase, cause) || !Is(withPhase, cause) {
		t.Error("agent errors should unwrap to their cause")
	}
	var ae *AgentError
	if !As(withPhase, &ae) || ae.Agent != "exploit" || ae.Phase != "chaining" {
		t.Errorf("As should recover the *AgentError: %+v", ae)
	}
}

func TestIsAsReexportStdlib(t *testing.T) {
	// The convenience re-exports must behave exactly like the stdlib.
	wrapped := fmt.Errorf("ctx: %w", ErrTimeout)
	if !Is(wrapped, ErrTimeout) {
		t.Error("Is should match a wrapped sentinel")
	}
	if Is(wrapped, ErrCampaignAborted) {
		t.Error("Is should not match an unrelated sentinel")
	}
}
