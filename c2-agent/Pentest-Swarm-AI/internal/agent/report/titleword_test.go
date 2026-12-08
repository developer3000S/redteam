package report

import (
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestTitleWord(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "lowercase severity is capitalized", in: "critical", want: "Critical"},
		{name: "high", in: "high", want: "High"},
		{name: "empty stays empty", in: "", want: ""},
		{name: "already capitalized is unchanged", in: "Low", want: "Low"},
		{name: "single letter", in: "x", want: "X"},
		{name: "only the first rune is touched", in: "medium risk", want: "Medium risk"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := titleWord(tt.in); got != tt.want {
				t.Errorf("titleWord(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestBuildSubmissionView_SeverityTitleCased locks in that the view-model
// presents the severity level title-cased for the submission templates.
func TestBuildSubmissionView_SeverityTitleCased(t *testing.T) {
	tests := []struct {
		severity pipeline.Severity
		want     string
	}{
		{pipeline.SeverityCritical, "Critical"},
		{pipeline.SeverityHigh, "High"},
		{pipeline.SeverityMedium, "Medium"},
		{pipeline.SeverityLow, "Low"},
	}
	for _, tt := range tests {
		t.Run(string(tt.severity), func(t *testing.T) {
			rf := pipeline.ReportFinding{Title: "t", Severity: tt.severity}
			v := BuildSubmissionView(rf, nil, nil)
			if v.Severity != tt.want {
				t.Errorf("Severity = %q, want %q", v.Severity, tt.want)
			}
		})
	}
}
