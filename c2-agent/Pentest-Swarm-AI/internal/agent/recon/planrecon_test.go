package recon

import (
	"reflect"
	"testing"
)

// TestPlanRecon_ToolOrderByTargetType pins the tool pipeline PlanRecon selects
// for each target shape: a bare IPv4, a URL (with and without active scanning),
// and a bare domain. It guards the target-dispatch switch and the active-scan
// arsenal append.
func TestPlanRecon_ToolOrderByTargetType(t *testing.T) {
	tests := []struct {
		name       string
		target     string
		activeScan bool
		want       []string
	}{
		{
			name:   "ipv4 target runs the port-scan pipeline",
			target: "192.168.1.1",
			want:   []string{"naabu", "httpx", "nuclei"},
		},
		{
			name:   "url target runs the passive web pipeline",
			target: "https://example.com",
			want:   []string{"httpx", "katana", "gau", "nuclei"},
		},
		{
			name:       "url target with active scan appends the web-app arsenal",
			target:     "http://example.com",
			activeScan: true,
			want:       []string{"httpx", "katana", "gau", "nuclei", "dalfox", "sqlmap", "nikto", "ffuf", "crlfuzz", "gxss"},
		},
		{
			name:       "active scan is ignored for a bare IP target",
			target:     "10.0.0.1",
			activeScan: true,
			want:       []string{"naabu", "httpx", "nuclei"},
		},
		{
			name:   "domain target runs the full recon pipeline",
			target: "example.com",
			want:   []string{"subfinder", "dnsx", "naabu", "httpx", "katana", "gau", "nuclei"},
		},
		{
			name:       "active scan is ignored for a bare domain target",
			target:     "example.com",
			activeScan: true,
			want:       []string{"subfinder", "dnsx", "naabu", "httpx", "katana", "gau", "nuclei"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &ReconAgent{activeScan: tt.activeScan}
			plan := r.PlanRecon(tt.target)

			if plan.Target != tt.target {
				t.Errorf("Target = %q, want %q", plan.Target, tt.target)
			}
			if !reflect.DeepEqual(plan.ToolOrder, tt.want) {
				t.Errorf("ToolOrder = %v, want %v", plan.ToolOrder, tt.want)
			}
		})
	}
}
