package internal

import (
	"testing"
)

func TestCategorizeSecretlintResults_Empty(t *testing.T) {
	result := CategorizeSecretlintResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeSecretlintResults_InvalidJSON(t *testing.T) {
	result := CategorizeSecretlintResults("nope", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeSecretlintResults_WithFindings(t *testing.T) {
	input := `[
		{
			"filePath": "/tmp/test/.env",
			"messages": [
				{"ruleId": "@secretlint/secretlint-rule-aws", "message": "found AWS Access Key ID", "line": 2, "column": 11, "severity": 2}
			]
		},
		{
			"filePath": "/tmp/test/config.js",
			"messages": [
				{"ruleId": "@secretlint/secretlint-rule-preset-recommend", "message": "found token", "line": 5, "column": 1, "severity": "error"}
			]
		}
	]`

	result := CategorizeSecretlintResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	first := result[SECURITY_ISSUES][0].(map[string]interface{})
	if first["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH for numeric 2, got %v", first["severity"])
	}
	if first["check_id"] != "@secretlint/secretlint-rule-aws" {
		t.Errorf("expected ruleId as check_id, got %v", first["check_id"])
	}
	if first["path"] != "/.env" {
		t.Errorf("expected relative path /.env, got %v", first["path"])
	}
	if first["line"] != 2 {
		t.Errorf("expected line 2, got %v", first["line"])
	}

	second := result[SECURITY_ISSUES][1].(map[string]interface{})
	if second["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH for string error, got %v", second["severity"])
	}
}
