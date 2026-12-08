package scope

import "testing"

// AllowedPorts restricts testing to the listed ports; empty = all.
func TestAllowedPortsEnforced(t *testing.T) {
	sc := ScopeDefinition{AllowedDomains: []string{"app.example.com"}, AllowedPorts: []int{443}}
	cases := []struct {
		target string
		ok     bool
	}{
		{"https://app.example.com", true},       // 443 default — allowed
		{"https://app.example.com:443/x", true}, // explicit 443
		{"http://app.example.com", false},       // 80 default — not allowed
		{"http://app.example.com:8080", false},  // 8080 — not allowed
		{"app.example.com", true},               // no port known — can't enforce, passes host
	}
	for _, c := range cases {
		err := Validate(c.target, sc)
		if (err == nil) != c.ok {
			t.Errorf("Validate(%q) err=%v, want ok=%v", c.target, err, c.ok)
		}
	}
	// Empty AllowedPorts allows any port.
	open := ScopeDefinition{AllowedDomains: []string{"app.example.com"}}
	if err := Validate("http://app.example.com:8080", open); err != nil {
		t.Errorf("empty AllowedPorts should allow any port, got %v", err)
	}
}

// Excluded CIDRs are rejected even when inside an allowed range.
func TestExcludedCIDRWins(t *testing.T) {
	sc := ScopeDefinition{AllowedCIDRs: []string{"10.0.0.0/8"}, ExcludedCIDRs: []string{"10.0.0.5/32"}}
	if err := Validate("10.0.0.9", sc); err != nil {
		t.Errorf("10.0.0.9 is in-scope, got %v", err)
	}
	if err := Validate("10.0.0.5", sc); err == nil {
		t.Error("10.0.0.5 is excluded, expected a scope violation")
	}
}
