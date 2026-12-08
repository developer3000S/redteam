package jira

import "testing"

func TestTitleCase(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"critical", "Critical"},
		{"high", "High"},
		{"two words", "Two Words"},
		{"already Title", "Already Title"},
		{"  leading", "  Leading"},
		{"mixed-CASE here", "Mixed-CASE Here"},
	}
	for _, tt := range tests {
		if got := titleCase(tt.in); got != tt.want {
			t.Errorf("titleCase(%q) = %q want %q", tt.in, got, tt.want)
		}
	}
}
