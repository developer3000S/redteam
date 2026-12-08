package internal

import (
	"testing"
)

func TestCategorizeTflintResults_Empty(t *testing.T) {
	result := CategorizeTflintResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeTflintResults_InvalidJSON(t *testing.T) {
	result := CategorizeTflintResults("{bad", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeTflintResults_WithIssues(t *testing.T) {
	input := `{
		"issues": [
			{
				"rule": {"name": "terraform_deprecated_interpolation", "severity": "warning"},
				"message": "Interpolation-only expressions are deprecated",
				"range": {"filename": "/tmp/test/main.tf", "start": {"line": 10, "column": 3}, "end": {"line": 10}}
			},
			{
				"rule": {"name": "aws_instance_invalid_type", "severity": "error"},
				"message": "Invalid instance type",
				"range": {"filename": "/tmp/test/ec2.tf", "start": {"line": 4, "column": 1}, "end": {"line": 4}}
			}
		],
		"errors": []
	}`

	result := CategorizeTflintResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	first := result[SECURITY_ISSUES][0].(map[string]interface{})
	if first["severity"] != "MEDIUM" {
		t.Errorf("expected severity MEDIUM for warning, got %v", first["severity"])
	}
	if first["check_id"] != "terraform_deprecated_interpolation" {
		t.Errorf("expected rule name as check_id, got %v", first["check_id"])
	}
	if first["path"] != "/main.tf" {
		t.Errorf("expected relative path /main.tf, got %v", first["path"])
	}
	if first["line"] != 10 {
		t.Errorf("expected line 10, got %v", first["line"])
	}

	second := result[SECURITY_ISSUES][1].(map[string]interface{})
	if second["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH for error, got %v", second["severity"])
	}
}
