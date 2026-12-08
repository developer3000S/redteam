package agents

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestVulnToClassifiedFinding(t *testing.T) {
	cid := uuid.New()

	t.Run("cve reference and high severity", func(t *testing.T) {
		v := pipeline.VulnerabilityRecord{
			Tool:        "nuclei",
			Title:       "Apache Struts RCE",
			Severity:    "High",
			URL:         "http://t.example/app",
			Description: "Remote code execution via OGNL.",
			Reference:   "cve-2017-5638",
		}
		cf := vulnToClassifiedFinding(cid, v)

		if cf.CampaignID != cid {
			t.Errorf("CampaignID = %v, want %v", cf.CampaignID, cid)
		}
		if cf.Severity != pipeline.SeverityHigh {
			t.Errorf("Severity = %v, want high", cf.Severity)
		}
		if cf.CVSSScore != 8.0 {
			t.Errorf("CVSSScore = %v, want 8.0", cf.CVSSScore)
		}
		if len(cf.CVEIDs) != 1 || cf.CVEIDs[0] != "CVE-2017-5638" {
			t.Errorf("CVEIDs = %v, want [CVE-2017-5638] (upper-cased)", cf.CVEIDs)
		}
		if cf.Target != "http://t.example/app" {
			t.Errorf("Target = %q", cf.Target)
		}
		if cf.AttackCategory != "nuclei" {
			t.Errorf("AttackCategory = %q, want nuclei", cf.AttackCategory)
		}
		if !strings.Contains(cf.Description, "ref: cve-2017-5638") {
			t.Errorf("Description should cite the reference, got %q", cf.Description)
		}
	})

	t.Run("info severity normalizes and no cve", func(t *testing.T) {
		v := pipeline.VulnerabilityRecord{
			Tool:      "nikto",
			Title:     "Server banner disclosed",
			Severity:  "info",
			Reference: "nikto-12345", // not a CVE
		}
		cf := vulnToClassifiedFinding(cid, v)

		if cf.Severity != pipeline.SeverityInformational {
			t.Errorf("Severity = %v, want informational", cf.Severity)
		}
		if len(cf.CVEIDs) != 0 {
			t.Errorf("CVEIDs = %v, want none for a non-CVE reference", cf.CVEIDs)
		}
		// Description falls back to Title when Description is empty.
		if !strings.HasPrefix(cf.Description, "Server banner disclosed") {
			t.Errorf("Description should fall back to Title, got %q", cf.Description)
		}
	})

	t.Run("empty severity becomes informational", func(t *testing.T) {
		cf := vulnToClassifiedFinding(cid, pipeline.VulnerabilityRecord{Tool: "x", Title: "y"})
		if cf.Severity != pipeline.SeverityInformational {
			t.Errorf("Severity = %v, want informational", cf.Severity)
		}
		if cf.CVSSScore != 0.0 {
			t.Errorf("CVSSScore = %v, want 0.0 for informational", cf.CVSSScore)
		}
	})
}
