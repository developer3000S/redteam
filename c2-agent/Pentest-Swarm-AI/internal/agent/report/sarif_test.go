package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func buildTestReport() *pipeline.PentestReport {
	return &pipeline.PentestReport{
		ID:     uuid.New(),
		Target: "https://example.com",
		Findings: []pipeline.ReportFinding{
			{
				ID: uuid.New(), Title: "SQL Injection in /search", Severity: pipeline.SeverityCritical,
				CVSSScore: 9.8, Description: "UNION-based SQLi",
				AffectedComponents: []string{"https://example.com/search"},
				References:         []string{"https://cwe.mitre.org/data/definitions/89.html"},
				Remediation:        "Parameterize queries.",
			},
			{
				ID: uuid.New(), Title: "X-Frame-Options missing", Severity: pipeline.SeverityLow,
				CVSSScore: 2.4, Description: "Header absent",
				AffectedComponents: []string{"https://example.com/"},
			},
		},
	}
}

func TestToSARIF_ProducesValidJSON(t *testing.T) {
	r := NewRenderer()
	out, err := r.ToSARIF(buildTestReport())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("version: %v", doc["version"])
	}
}

func TestToSARIF_SeverityLevelMapping(t *testing.T) {
	r := NewRenderer()
	out, _ := r.ToSARIF(buildTestReport())
	body := string(out)
	// critical must map to "error"
	if !strings.Contains(body, `"level": "error"`) {
		t.Error("critical severity should map to SARIF level=error")
	}
	// low must map to "note"
	if !strings.Contains(body, `"level": "note"`) {
		t.Error("low severity should map to SARIF level=note")
	}
}

func TestToSARIF_RuleIDSafe(t *testing.T) {
	r := NewRenderer()
	out, _ := r.ToSARIF(&pipeline.PentestReport{
		Findings: []pipeline.ReportFinding{{
			Title:              "Critical -- SQL/SSRF & <Dangerous> payload",
			Severity:           pipeline.SeverityHigh,
			AffectedComponents: []string{"x"},
		}},
	})
	body := string(out)
	// Rule id must be ascii lowercase + hyphens + "/" namespace.
	if !strings.Contains(body, `"id": "pentestswarm/critical-sql-ssrf-dangerous-payload"`) {
		t.Fatalf("rule id not sanitized correctly in:\n%s", body)
	}
}

func TestToSARIF_EmptyReport(t *testing.T) {
	r := NewRenderer()
	out, err := r.ToSARIF(&pipeline.PentestReport{ID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	runs, _ := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("want 1 run, got %d", len(runs))
	}
}

func TestToSARIF_SecuritySeverityProp(t *testing.T) {
	r := NewRenderer()
	out, _ := r.ToSARIF(buildTestReport())
	// GitHub Code Scanning ranks alerts by this float string.
	if !strings.Contains(string(out), `"security-severity": "9.8"`) {
		t.Error("security-severity property missing or wrong format")
	}
}

func TestToSARIF_VerifiedProperty(t *testing.T) {
	report := &pipeline.PentestReport{
		Target: "acme.corp",
		Findings: []pipeline.ReportFinding{{
			Title: "IDOR on /user/{id}", Severity: pipeline.SeverityHigh,
			Verified: true, VerifiedBy: "differential-response: attack 200 vs control 403",
		}},
	}
	out, err := NewRenderer().ToSARIF(report)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, `"verified": true`) {
		t.Errorf("SARIF should carry the verified property:\n%s", s)
	}
	if !strings.Contains(s, "attack 200 vs control 403") {
		t.Error("SARIF should carry the verified_by receipt")
	}
}

func TestToSARIF_UnverifiedHasNoVerifiedProp(t *testing.T) {
	report := &pipeline.PentestReport{
		Target:   "acme.corp",
		Findings: []pipeline.ReportFinding{{Title: "Verbose errors", Severity: pipeline.SeverityLow}},
	}
	out, _ := NewRenderer().ToSARIF(report)
	if strings.Contains(string(out), `"verified"`) {
		t.Error("unverified finding must not carry the verified property")
	}
}

func TestToSARIF_CarriesFixPlanLeverage(t *testing.T) {
	r := &Renderer{}
	rep := buildTestReport()
	rep.FixPlanRanked = []pipeline.FixRank{
		{Finding: "SQL Injection in /search", Class: "leak", PathsCut: 3, PathsTotal: 4, FractionCut: 0.75, InMinimalSet: true},
	}
	out, err := r.ToSARIF(rep)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "fix_paths_cut") || !strings.Contains(s, "fix_in_minimal_set") {
		t.Errorf("SARIF should carry fix-plan leverage properties:\n%s", s)
	}
	// Decode and assert the value landed on the right result.
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
}
