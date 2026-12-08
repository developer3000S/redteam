package internal

import (
	"testing"
)

func TestCategorizeSobelowResults_Empty(t *testing.T) {
	result := CategorizeSobelowResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeSobelowResults_InvalidJSON(t *testing.T) {
	result := CategorizeSobelowResults("{bad", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeSobelowResults_WithFindings(t *testing.T) {
	input := `{
		"findings": {
			"high_confidence": [
				{"type": "Config.CSRF", "file": "/tmp/test/lib/app_web/router.ex", "line": 5}
			],
			"medium_confidence": [
				{"type": "XSS.Raw", "file": "/tmp/test/lib/app_web/templates/page.html.eex", "line": 12, "details": "raw/1 with user input"}
			],
			"low_confidence": []
		},
		"total_findings": 2
	}`

	result := CategorizeSobelowResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	var high map[string]interface{}
	var medium map[string]interface{}
	for _, raw := range result[SECURITY_ISSUES] {
		f := raw.(map[string]interface{})
		switch f["check_id"] {
		case "Config.CSRF":
			high = f
		case "XSS.Raw":
			medium = f
		}
	}
	if high == nil || medium == nil {
		t.Fatal("expected both high and medium findings")
	}
	if high["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH, got %v", high["severity"])
	}
	if high["path"] != "/lib/app_web/router.ex" {
		t.Errorf("expected relative path, got %v", high["path"])
	}
	if high["line"] != 5 {
		t.Errorf("expected line 5, got %v", high["line"])
	}
	if medium["severity"] != "MEDIUM" {
		t.Errorf("expected severity MEDIUM, got %v", medium["severity"])
	}
	if medium["confidence"] != "MEDIUM" {
		t.Errorf("expected confidence MEDIUM, got %v", medium["confidence"])
	}
}
