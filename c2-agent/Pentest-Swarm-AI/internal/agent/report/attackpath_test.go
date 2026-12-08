package report

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestSummarizeAndRenderAttackPath(t *testing.T) {
	findings := []pipeline.ClassifiedFinding{
		{ID: uuid.New(), Title: "Leaked API credential", AttackCategory: "credential", Severity: pipeline.SeverityHigh, CVSSScore: 8, Confidence: "high"},
		{ID: uuid.New(), Title: "BFLA admin function", AttackCategory: "bfla", Severity: pipeline.SeverityCritical, CVSSScore: 9.5, Confidence: "high"},
	}
	path := summarizeAttackPath(findings, "admin takeover")
	if len(path) < 2 || !strings.Contains(path[0], "admin takeover") {
		t.Fatalf("expected a rendered path to the objective, got %v", path)
	}
	md, err := NewRenderer().ToMarkdown(&pipeline.PentestReport{ID: uuid.New(), Target: "x", AttackPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "## Attack Path to Objective") {
		t.Errorf("Attack Path section missing:\n%s", md)
	}
}

// A verified finding on the path is marked "✅ verified" in the rendered steps.
func TestSummarizeAttackPath_MarksVerifiedStep(t *testing.T) {
	vf := pipeline.ClassifiedFinding{ID: uuid.New(), Title: "BFLA admin function", AttackCategory: "bfla", Severity: pipeline.SeverityCritical, CVSSScore: 9.5, Confidence: "high", Verified: true}
	path := summarizeAttackPath([]pipeline.ClassifiedFinding{vf}, "admin takeover")
	joined := strings.Join(path, "\n")
	if !strings.Contains(joined, "✅ verified") {
		t.Errorf("expected a verified step marker in the path:\n%s", joined)
	}
}
