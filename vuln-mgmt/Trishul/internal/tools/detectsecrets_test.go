package internal

import (
	"testing"
)

func TestCategorizeDetectSecretsResults_Empty(t *testing.T) {
	result := CategorizeDetectSecretsResults("", "/tmp/test")
	if result == nil {
		t.Fatal("expected non-nil result for empty input")
	}
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 security issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeDetectSecretsResults_InvalidJSON(t *testing.T) {
	result := CategorizeDetectSecretsResults("{not valid", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeDetectSecretsResults_WithFindings(t *testing.T) {
	input := `{
		"version": "1.4.0",
		"results": {
			"/tmp/test/config/secrets.yml": [
				{"type": "AWS Access Key", "line_number": 12, "hashed_secret": "abc123"},
				{"type": "Base64 High Entropy String", "line_number": 20, "hashed_secret": "def456"}
			],
			"/tmp/test/.env": [
				{"type": "Secret Keyword", "line_number": 3, "hashed_secret": "ghi789"}
			]
		}
	}`

	result := CategorizeDetectSecretsResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 3 {
		t.Fatalf("expected 3 security issues, got %d", len(result[SECURITY_ISSUES]))
	}

	// collect findings by path for stable assertions (map iteration order is random)
	var awsFinding map[string]interface{}
	for _, raw := range result[SECURITY_ISSUES] {
		f := raw.(map[string]interface{})
		if f["check_id"] == "AWS Access Key" {
			awsFinding = f
		}
	}
	if awsFinding == nil {
		t.Fatal("expected to find the AWS Access Key finding")
	}
	if awsFinding["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH, got %v", awsFinding["severity"])
	}
	if awsFinding["line"] != 12 {
		t.Errorf("expected line 12, got %v", awsFinding["line"])
	}
	if awsFinding["path"] != "/config/secrets.yml" {
		t.Errorf("expected relative path /config/secrets.yml, got %v", awsFinding["path"])
	}
	cwe, ok := awsFinding["cwe"].([]string)
	if !ok || len(cwe) != 1 || cwe[0] != "CWE-798" {
		t.Errorf("expected cwe [CWE-798], got %v", awsFinding["cwe"])
	}
}
