package internal

import (
	"testing"
)

func TestCategorizeAnsibleLintResults_Empty(t *testing.T) {
	result := CategorizeAnsibleLintResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeAnsibleLintResults_InvalidJSON(t *testing.T) {
	result := CategorizeAnsibleLintResults("{bad", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeAnsibleLintResults_WithIssues(t *testing.T) {
	input := `[
		{
			"type": "issue",
			"check_name": "risky-shell-pipe",
			"categories": ["idiom"],
			"severity": "major",
			"description": "Shells that use pipes should set the pipefail option.",
			"location": {"path": "/tmp/test/playbook.yml", "lines": {"begin": 15}}
		},
		{
			"type": "issue",
			"check_name": "yaml[line-length]",
			"severity": "minor",
			"description": "Line too long",
			"location": {"path": "/tmp/test/roles/web/tasks/main.yml", "lines": {"begin": 3}}
		}
	]`

	result := CategorizeAnsibleLintResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	first := result[SECURITY_ISSUES][0].(map[string]interface{})
	if first["severity"] != "MEDIUM" {
		t.Errorf("expected severity MEDIUM for major, got %v", first["severity"])
	}
	if first["check_id"] != "risky-shell-pipe" {
		t.Errorf("expected check_id risky-shell-pipe, got %v", first["check_id"])
	}
	if first["path"] != "/playbook.yml" {
		t.Errorf("expected relative path /playbook.yml, got %v", first["path"])
	}
	if first["line"] != 15 {
		t.Errorf("expected line 15, got %v", first["line"])
	}

	second := result[SECURITY_ISSUES][1].(map[string]interface{})
	if second["severity"] != "LOW" {
		t.Errorf("expected severity LOW for minor, got %v", second["severity"])
	}
}
