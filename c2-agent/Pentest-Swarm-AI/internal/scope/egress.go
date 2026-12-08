package scope

import (
	"context"
	"net"

	apperrors "github.com/Armur-Ai/Pentest-Swarm-AI/internal/errors"
)

// ScopedDialContext returns a net Dialer.DialContext that refuses to open a
// connection to any host outside the scope — a last-line EGRESS guard sitting
// beneath the request- and command-level scope checks (SAFE-6, OSS base).
//
// It reuses Validate on the dial target ("host:port"), so anything already in
// scope dials exactly as before — this adds no new breakage for in-scope
// traffic, only blocks what shouldn't have left the box. Note: this guards
// Go-native connections (the swarm's HTTP/oracle paths); external tool
// subprocesses are bounded by the command-scope validation, and a full
// kernel-level egress jail covering subprocesses is the commercial-tier version.
//
// base may be nil (a default dialer is used).
func ScopedDialContext(def ScopeDefinition, base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := Validate(addr, def); err != nil {
			return nil, &apperrors.ScopeViolationError{
				Target: addr,
				Scope:  "egress",
				Detail: "out-of-scope egress blocked by the sandbox",
			}
		}
		return base.DialContext(ctx, network, addr)
	}
}
