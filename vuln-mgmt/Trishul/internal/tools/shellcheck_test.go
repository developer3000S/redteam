package internal

import (
	"testing"
)

func TestCategorizeShellcheckResults_Empty(t *testing.T) {
	result := CategorizeShellcheckResults("", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for empty input, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeShellcheckResults_InvalidJSON(t *testing.T) {
	result := CategorizeShellcheckResults("not json", "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 0 {
		t.Errorf("expected 0 issues for invalid JSON, got %d", len(result[SECURITY_ISSUES]))
	}
}

func TestCategorizeShellcheckResults_FlatArray(t *testing.T) {
	input := `[
		{"file":"/tmp/test/deploy.sh","line":4,"endLine":4,"column":10,"level":"error","code":2086,"message":"Double quote to prevent globbing."},
		{"file":"/tmp/test/deploy.sh","line":8,"endLine":8,"column":1,"level":"warning","code":2034,"message":"FOO appears unused."},
		{"file":"/tmp/test/deploy.sh","line":9,"endLine":9,"column":1,"level":"info","code":2164,"message":"Use cd ... || exit."}
	]`

	result := CategorizeShellcheckResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 3 {
		t.Fatalf("expected 3 issues, got %d", len(result[SECURITY_ISSUES]))
	}

	first := result[SECURITY_ISSUES][0].(map[string]interface{})
	if first["severity"] != "HIGH" {
		t.Errorf("expected severity HIGH for error level, got %v", first["severity"])
	}
	if first["check_id"] != "SC2086" {
		t.Errorf("expected check_id SC2086, got %v", first["check_id"])
	}
	if first["path"] != "/deploy.sh" {
		t.Errorf("expected relative path /deploy.sh, got %v", first["path"])
	}
	if first["line"] != 4 {
		t.Errorf("expected line 4, got %v", first["line"])
	}

	second := result[SECURITY_ISSUES][1].(map[string]interface{})
	if second["severity"] != "MEDIUM" {
		t.Errorf("expected severity MEDIUM for warning level, got %v", second["severity"])
	}
	third := result[SECURITY_ISSUES][2].(map[string]interface{})
	if third["severity"] != "LOW" {
		t.Errorf("expected severity LOW for info level, got %v", third["severity"])
	}
}

func TestCategorizeShellcheckResults_WrappedJSON1(t *testing.T) {
	input := `{"comments":[
		{"file":"/tmp/test/run.bash","line":1,"endLine":1,"column":1,"level":"warning","code":2148,"message":"Add a shebang."}
	]}`
	result := CategorizeShellcheckResults(input, "/tmp/test")
	if len(result[SECURITY_ISSUES]) != 1 {
		t.Fatalf("expected 1 issue from wrapped json1, got %d", len(result[SECURITY_ISSUES]))
	}
}
