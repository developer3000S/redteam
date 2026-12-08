package internal

import (
	"testing"
)

func TestCategorizeNjsscanResults_Empty(t *testing.T) {
	result := CategorizeNjsscanResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeNjsscanResults_InvalidJSON(t *testing.T) {
	result := CategorizeNjsscanResults("{bad", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeNjsscanResults_WithFindings(t *testing.T) {
	input := `{
		"nodejs": {
			"node_sqli_injection": {
				"files": [
					{"file_path": "/tmp/test/routes/user.js", "match_lines": [12, 12], "match_string": "db.query(..."}
				],
				"metadata": {
					"severity": "ERROR",
					"cwe": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
					"owasp": "A1: Injection",
					"description": "SQL Injection"
				}
			}
		},
		"templates": {
			"express_xss": {
				"files": [
					{"file_path": "/tmp/test/views/index.ejs", "match_lines": [3, 3]}
				],
				"metadata": {"severity": "WARNING", "cwe": "CWE-79", "description": "XSS"}
			}
		},
		"errors": []
	}`

	result := CategorizeNjsscanResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	var sqli map[string]interface{}
	var xss map[string]interface{}
	for _, raw := range result[SECURITY_ISSUES] {
		f := raw.(map[string]interface{})
		switch f["check_id"] {
		case "node_sqli_injection":
			sqli = f
		case "express_xss":
			xss = f
		}
	}
	if sqli == nil || xss == nil {
		t.Fatal("expected both nodejs and templates findings")
	}
	if sqli["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH for ERROR, got %v", sqli["severity"])
	}
	if sqli["line"] != 12 {
		t.Errorf("expected line 12, got %v", sqli["line"])
	}
	if sqli["path"] != "/routes/user.js" {
		t.Errorf("expected relative path, got %v", sqli["path"])
	}
	cwe := sqli["cwe"].([]string)
	if len(cwe) != 1 || cwe[0] != "CWE-89" {
		t.Errorf("expected [CWE-89], got %v", cwe)
	}
	if xss["severity"] != "MEDIUM" {
		t.Errorf("expected severity MEDIUM for WARNING, got %v", xss["severity"])
	}
}
