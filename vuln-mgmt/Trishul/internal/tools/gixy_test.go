package internal

import (
	"testing"
)

func TestCategorizeGixyResults_Empty(t *testing.T) {
	result := CategorizeGixyResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeGixyResults_InvalidJSON(t *testing.T) {
	result := CategorizeGixyResults("nope", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeGixyResults_WithFindings(t *testing.T) {
	input := `[
		{
			"path": "/tmp/test/nginx.conf",
			"plugin": "ssrf",
			"summary": "Server Side Request Forgery",
			"severity": "HIGH",
			"reason": "proxy_pass uses a user-controlled variable",
			"description": "..."
		},
		{
			"path": "/tmp/test/nginx.conf",
			"plugin": "host_spoofing",
			"summary": "Host header spoofing",
			"severity": "MEDIUM",
			"reason": "request Host is used"
		}
	]`

	result := CategorizeGixyResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	first := result[SECURITY_ISSUES][0].(map[string]interface{})
	if first["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH, got %v", first["severity"])
	}
	if first["check_id"] != "ssrf" {
		t.Errorf("expected check_id ssrf, got %v", first["check_id"])
	}
	if first["path"] != "/nginx.conf" {
		t.Errorf("expected relative path /nginx.conf, got %v", first["path"])
	}
}
