package agents

import (
	"testing"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestPheromoneForSeverity(t *testing.T) {
	cases := []struct {
		name         string
		sev          pipeline.Severity
		wantBase     float64
		wantHalfLife int
	}{
		{"critical", pipeline.SeverityCritical, 1.0, 6 * 3600},
		{"high", pipeline.SeverityHigh, 0.9, 3 * 3600},
		{"medium", pipeline.SeverityMedium, 0.6, 3600},
		{"low", pipeline.SeverityLow, 0.4, 1800},
		{"informational falls through to default", pipeline.SeverityInformational, 0.2, 600},
		{"unknown falls through to default", pipeline.Severity("bogus"), 0.2, 600},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base, halfLife := pheromoneForSeverity(c.sev)
			if base != c.wantBase {
				t.Errorf("base = %v, want %v", base, c.wantBase)
			}
			if halfLife != c.wantHalfLife {
				t.Errorf("halfLifeSec = %v, want %v", halfLife, c.wantHalfLife)
			}
		})
	}
}

func TestMapBurpSeverity(t *testing.T) {
	cases := []struct {
		in   string
		want pipeline.Severity
	}{
		{"High", pipeline.SeverityHigh},
		{"Medium", pipeline.SeverityMedium},
		{"Low", pipeline.SeverityLow},
		{"Information", pipeline.SeverityInformational},
		{"", pipeline.SeverityMedium},         // unknown defaults to medium
		{"Critical", pipeline.SeverityMedium}, // Burp has no Critical tier
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			if got := mapBurpSeverity(c.in); got != c.want {
				t.Errorf("mapBurpSeverity(%q) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

func TestBurpSeverityScale(t *testing.T) {
	cases := []struct {
		sev  pipeline.Severity
		want float64
	}{
		{pipeline.SeverityCritical, 1.0},
		{pipeline.SeverityHigh, 0.95},
		{pipeline.SeverityMedium, 0.7},
		{pipeline.SeverityLow, 0.4},
		{pipeline.SeverityInformational, 0.2},
	}
	for _, c := range cases {
		if got := burpSeverityScale(c.sev); got != c.want {
			t.Errorf("burpSeverityScale(%v) = %v, want %v", c.sev, got, c.want)
		}
	}
}

func TestCvssForSeverity(t *testing.T) {
	cases := []struct {
		sev  pipeline.Severity
		want float64
	}{
		{pipeline.SeverityCritical, 9.5},
		{pipeline.SeverityHigh, 8.0},
		{pipeline.SeverityMedium, 5.5},
		{pipeline.SeverityLow, 3.0},
		{pipeline.SeverityInformational, 0.0},
	}
	for _, c := range cases {
		if got := cvssForSeverity(c.sev); got != c.want {
			t.Errorf("cvssForSeverity(%v) = %v, want %v", c.sev, got, c.want)
		}
	}
}

func TestCvssForImpact(t *testing.T) {
	cases := []struct {
		sev  pipeline.Severity
		want float64
	}{
		{pipeline.SeverityCritical, 9.1},
		{pipeline.SeverityHigh, 8.2},
		{pipeline.SeverityMedium, 5.5},
		{pipeline.SeverityLow, 3.5}, // low + anything unknown -> default
		{pipeline.Severity("x"), 3.5},
	}
	for _, c := range cases {
		if got := cvssForImpact(c.sev); got != c.want {
			t.Errorf("cvssForImpact(%v) = %v, want %v", c.sev, got, c.want)
		}
	}
}

func TestPocWorthy(t *testing.T) {
	cases := []struct {
		sev  pipeline.Severity
		want bool
	}{
		{pipeline.SeverityCritical, true},
		{pipeline.SeverityHigh, true},
		{pipeline.SeverityMedium, true},
		{pipeline.SeverityLow, false},
		{pipeline.SeverityInformational, false},
	}
	for _, c := range cases {
		if got := pocWorthy(c.sev); got != c.want {
			t.Errorf("pocWorthy(%v) = %v, want %v", c.sev, got, c.want)
		}
	}
}

func TestFirstNonEmpty(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"first wins", []string{"a", "b"}, "a"},
		{"skips leading empties", []string{"", "", "c"}, "c"},
		{"all empty", []string{"", ""}, ""},
		{"no args", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := firstNonEmpty(c.in...); got != c.want {
				t.Errorf("firstNonEmpty(%v) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestSanitizeFilename(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"report.md", "report.md"},
		{"a/b c", "a-b-c"},
		{"../../etc/passwd", "etc-passwd"},
		{"", "report"},
		{"@@@", "report"},
		{"--leading.trailing--", "leading.trailing"},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			if got := sanitizeFilename(c.in); got != c.want {
				t.Errorf("sanitizeFilename(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestCommandURL(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		want string
	}{
		{"long flag", "sqlmap --url http://x/?id=1", "http://x/?id=1"},
		{"short flag", "tool -u http://y", "http://y"},
		{"strips quotes", `tool -u "http://z"`, "http://z"},
		{"no url flag", "tool --data foo", ""},
		{"flag without value", "tool --url", ""},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := commandURL(c.cmd); got != c.want {
				t.Errorf("commandURL(%q) = %q, want %q", c.cmd, got, c.want)
			}
		})
	}
}
