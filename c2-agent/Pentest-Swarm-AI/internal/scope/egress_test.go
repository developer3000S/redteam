package scope

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	apperrors "github.com/Armur-Ai/Pentest-Swarm-AI/internal/errors"
)

func TestScopedDialContextBlocksOutOfScope(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"allowed.example.com"}}
	dc := ScopedDialContext(def, &net.Dialer{Timeout: 150 * time.Millisecond})

	// Out of scope → blocked before any dial, with a scope violation.
	_, err := dc(context.Background(), "tcp", "evil.example.com:443")
	var sv *apperrors.ScopeViolationError
	if err == nil || !errors.As(err, &sv) {
		t.Fatalf("out-of-scope: want ScopeViolationError, got %v", err)
	}

	// In scope → NOT a scope violation (it attempts the dial; a connection error
	// to the unreachable test host is fine, a scope violation is not).
	_, err2 := dc(context.Background(), "tcp", "allowed.example.com:9")
	if err2 != nil && errors.As(err2, &sv) {
		t.Fatalf("in-scope dial should not be a scope violation: %v", err2)
	}
}
