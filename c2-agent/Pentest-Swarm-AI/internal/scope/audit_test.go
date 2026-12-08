package scope

import (
	"errors"
	"testing"

	apperrors "github.com/Armur-Ai/Pentest-Swarm-AI/internal/errors"
)

// TestValidateAndLog verifies the behavior contract documented on
// ValidateAndLog: it is a logging wrapper that must return exactly what
// Validate returns, never masking or inventing a scope decision. This is
// security-critical: every tool adapter relies on ValidateAndLog to both
// enforce scope and leave an audit trail, so a divergence here could let an
// out-of-scope target slip through.
func TestValidateAndLog(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		def     ScopeDefinition
		wantErr bool
	}{
		{
			name:    "in-scope domain passes",
			target:  "example.com",
			def:     ScopeDefinition{AllowedDomains: []string{"example.com"}},
			wantErr: false,
		},
		{
			name:    "in-scope wildcard subdomain passes",
			target:  "api.example.com",
			def:     ScopeDefinition{AllowedDomains: []string{"*.example.com"}},
			wantErr: false,
		},
		{
			name:    "out-of-scope domain is rejected",
			target:  "evil.com",
			def:     ScopeDefinition{AllowedDomains: []string{"example.com"}},
			wantErr: true,
		},
		{
			name:    "empty scope rejects everything",
			target:  "example.com",
			def:     ScopeDefinition{},
			wantErr: true,
		},
		{
			name:   "excluded CIDR inside allowed CIDR is rejected",
			target: "10.0.0.5",
			def: ScopeDefinition{
				AllowedCIDRs:  []string{"10.0.0.0/8"},
				ExcludedCIDRs: []string{"10.0.0.0/24"},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotErr := ValidateAndLog("test-tool", tt.target, tt.def)
			// The wrapper must agree with Validate exactly.
			wantErr := Validate(tt.target, tt.def)

			if (gotErr != nil) != tt.wantErr {
				t.Fatalf("ValidateAndLog(%q) err = %v, wantErr = %v", tt.target, gotErr, tt.wantErr)
			}
			if (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("ValidateAndLog diverged from Validate: wrapper=%v raw=%v", gotErr, wantErr)
			}
			if gotErr != nil && wantErr != nil && gotErr.Error() != wantErr.Error() {
				t.Fatalf("ValidateAndLog altered the error: wrapper=%q raw=%q", gotErr, wantErr)
			}
		})
	}
}

// TestValidateAndLogReturnsUnderlyingError checks that the exact error value
// from Validate is propagated unchanged (not re-wrapped), so callers can still
// use errors.As on the scope-violation type.
func TestValidateAndLogReturnsUnderlyingError(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"example.com"}}
	raw := Validate("off-limits.com", def)
	wrapped := ValidateAndLog("tool", "off-limits.com", def)

	if raw == nil || wrapped == nil {
		t.Fatalf("expected both calls to error, raw=%v wrapped=%v", raw, wrapped)
	}
	// The scope-violation type must remain reachable through the wrapper so
	// callers can still branch on it with errors.As.
	var rawViolation, wrappedViolation *apperrors.ScopeViolationError
	if !errors.As(raw, &rawViolation) {
		t.Fatalf("Validate did not return a *ScopeViolationError: %v", raw)
	}
	if !errors.As(wrapped, &wrappedViolation) {
		t.Fatalf("ValidateAndLog hid the *ScopeViolationError: %v", wrapped)
	}
	if raw.Error() != wrapped.Error() {
		t.Fatalf("error text changed by wrapper: %q vs %q", raw, wrapped)
	}
}
