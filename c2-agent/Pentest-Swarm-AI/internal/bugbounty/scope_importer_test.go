package bugbounty

import (
	"strings"
	"testing"
)

func TestImportScope(t *testing.T) {
	tests := []struct {
		name            string
		program         *BugBountyProgram
		wantErr         bool
		wantDomains     []string
		wantCIDRs       []string
		wantExcluded    []string
		wantErrContains string
	}{
		{
			name: "domains and wildcards strip protocol and trailing slash",
			program: &BugBountyProgram{
				Handle: "acme",
				InScope: []ScopeAsset{
					{AssetType: "url", Identifier: "https://app.acme.com/"},
					{AssetType: "domain", Identifier: "acme.com"},
					{AssetType: "wildcard", Identifier: "http://*.acme.io"},
				},
			},
			wantDomains: []string{"app.acme.com", "acme.com", "*.acme.io"},
		},
		{
			name: "asset type matching is case-insensitive",
			program: &BugBountyProgram{
				Handle: "acme",
				InScope: []ScopeAsset{
					{AssetType: "URL", Identifier: "https://x.acme.com"},
					{AssetType: "CIDR", Identifier: "10.0.0.0/24"},
				},
			},
			wantDomains: []string{"x.acme.com"},
			wantCIDRs:   []string{"10.0.0.0/24"},
		},
		{
			name: "cidr and ip_address land in AllowedCIDRs",
			program: &BugBountyProgram{
				Handle: "acme",
				InScope: []ScopeAsset{
					{AssetType: "cidr", Identifier: "192.168.0.0/16"},
					{AssetType: "ip_address", Identifier: "203.0.113.7"},
				},
			},
			wantCIDRs: []string{"192.168.0.0/16", "203.0.113.7"},
		},
		{
			name: "out-of-scope cidr becomes an exclusion",
			program: &BugBountyProgram{
				Handle:     "acme",
				InScope:    []ScopeAsset{{AssetType: "cidr", Identifier: "10.0.0.0/8"}},
				OutOfScope: []ScopeAsset{{AssetType: "CIDR", Identifier: "10.1.0.0/16"}},
			},
			wantCIDRs:    []string{"10.0.0.0/8"},
			wantExcluded: []string{"10.1.0.0/16"},
		},
		{
			name: "unknown asset types are ignored",
			program: &BugBountyProgram{
				Handle: "acme",
				InScope: []ScopeAsset{
					{AssetType: "mobile_app", Identifier: "com.acme.app"},
					{AssetType: "domain", Identifier: "acme.com"},
				},
			},
			wantDomains: []string{"acme.com"},
		},
		{
			name: "no importable assets returns an error",
			program: &BugBountyProgram{
				Handle:  "empty-prog",
				InScope: []ScopeAsset{{AssetType: "source_code", Identifier: "repo"}},
			},
			wantErr:         true,
			wantErrContains: "empty-prog",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ImportScope(tt.program)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got scope %+v", got)
				}
				if tt.wantErrContains != "" && !strings.Contains(err.Error(), tt.wantErrContains) {
					t.Fatalf("error %q does not contain %q", err, tt.wantErrContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			assertStrings(t, "AllowedDomains", got.AllowedDomains, tt.wantDomains)
			assertStrings(t, "AllowedCIDRs", got.AllowedCIDRs, tt.wantCIDRs)
			assertStrings(t, "ExcludedCIDRs", got.ExcludedCIDRs, tt.wantExcluded)
		})
	}
}

func assertStrings(t *testing.T, field string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %v, want %v", field, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s[%d] = %q, want %q (full: %v)", field, i, got[i], want[i], got)
		}
	}
}
