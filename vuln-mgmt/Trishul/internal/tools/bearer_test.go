package internal

import (
	"testing"
)

func TestCategorizeBearerResults_Empty(t *testing.T) {
	result := CategorizeBearerResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeBearerResults_InvalidJSON(t *testing.T) {
	result := CategorizeBearerResults("{bad", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeBearerResults_WithFindings(t *testing.T) {
	input := `{
		"high": [
			{
				"id": "ruby_lang_logger",
				"title": "Logging of sensitive data detected.",
				"description": "Sensitive data in logs.",
				"cwe_ids": ["532", "200"],
				"filename": "/tmp/test/app/models/user.rb",
				"line_number": 42
			}
		],
		"medium": [
			{
				"id": "ruby_rails_weak_encryption",
				"title": "Weak encryption.",
				"cwe_ids": [327],
				"filename": "/tmp/test/config/init.rb",
				"line_number": 7
			}
		]
	}`

	result := CategorizeBearerResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	var high map[string]interface{}
	for _, raw := range result[SECURITY_ISSUES] {
		f := raw.(map[string]interface{})
		if f["check_id"] == "ruby_lang_logger" {
			high = f
		}
	}
	if high == nil {
		t.Fatal("expected the high-severity finding")
	}
	if high["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH, got %v", high["severity"])
	}
	if high["line"] != 42 {
		t.Errorf("expected line 42, got %v", high["line"])
	}
	if high["path"] != "/app/models/user.rb" {
		t.Errorf("expected relative path, got %v", high["path"])
	}
	cwe := high["cwe"].([]string)
	if len(cwe) != 2 || cwe[0] != "CWE-532" {
		t.Errorf("expected [CWE-532 CWE-200], got %v", cwe)
	}
}
