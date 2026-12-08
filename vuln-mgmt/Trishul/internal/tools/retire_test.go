package internal

import (
	"testing"
)

func TestCategorizeRetireResults_Empty(t *testing.T) {
	result := CategorizeRetireResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeRetireResults_InvalidJSON(t *testing.T) {
	result := CategorizeRetireResults("{bad", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeRetireResults_WithVulns(t *testing.T) {
	input := `{
		"version": "4.0.0",
		"data": [
			{
				"file": "/tmp/test/public/js/jquery.min.js",
				"results": [
					{
						"component": "jquery",
						"version": "1.8.3",
						"vulnerabilities": [
							{
								"severity": "medium",
								"identifiers": {"summary": "XSS via DOM manipulation", "CVE": ["CVE-2012-6708"], "CWE": ["CWE-79"]}
							},
							{
								"severity": "high",
								"identifiers": {"summary": "Prototype pollution", "CVE": ["CVE-2019-11358"]}
							}
						]
					}
				]
			}
		]
	}`

	result := CategorizeRetireResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	first := result[SECURITY_ISSUES][0].(map[string]interface{})
	if first["severity"] != "MEDIUM" {
		t.Errorf("expected severity MEDIUM, got %v", first["severity"])
	}
	if first["check_id"] != "CVE-2012-6708" {
		t.Errorf("expected CVE as check_id, got %v", first["check_id"])
	}
	if first["path"] != "/public/js/jquery.min.js" {
		t.Errorf("expected relative path, got %v", first["path"])
	}
	cwe := first["cwe"].([]string)
	if len(cwe) != 1 || cwe[0] != "CWE-79" {
		t.Errorf("expected [CWE-79], got %v", cwe)
	}

	second := result[SECURITY_ISSUES][1].(map[string]interface{})
	if second["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH, got %v", second["severity"])
	}
}
